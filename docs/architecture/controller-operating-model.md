# Controller Operating Model

How the controller behaves at runtime. This document governs controller implementation decisions — every controller feature and issue should be consistent with the model described here.

For the system-level operating model, see [operating-model.md](operating-model.md).
For the steward operating model, see [steward-operating-model.md](steward-operating-model.md).

## One Sentence

The controller is the central management server that stores and distributes cfgs, collects reports from stewards, orchestrates multi-node operations, runs cloud/SaaS workflows, and provides a REST API for administration.

## Lifecycle

### First Run (Initialization)

The controller distinguishes between first run and normal startup. First run requires explicit action — the controller never silently auto-generates infrastructure.

**Why**: If the controller auto-generated a CA and certs on every startup where it couldn't find existing ones, a misconfigured storage mount or wrong config path would silently create a new CA — breaking trust with every registered steward. This is a catastrophic failure disguised as a successful startup.

#### The `--init` command

Initialization is performed by running `controller --init --config /path/to/controller.cfg`. This is a one-shot command: it performs all initialization steps, prints the result (CA fingerprint, storage provider, timestamp), and exits. It does not start the server.

#### Init sequence

The `initialization.Run()` function performs the following steps in order:

1. **Pre-flight validation** — verifies that config is present, certificate management is enabled (`certificate.enable_cert_management: true`), and `certificate.ca_path` is set
2. **Idempotent guard** — reads the CA directory for an existing `.cfgms-initialized` marker. If the marker exists, init refuses to run and reports when and with what CA the controller was previously initialized. To re-initialize, the operator must remove the CA directory and run `--init` again
3. **Storage backend creation** — initializes the storage backend. Default configuration deployments use the composite flatfile + SQLite backend via `interfaces.CreateOSSStorageManager()`; production-scale deployments may configure a database backend via `interfaces.CreateAllStoresFromConfig()`
4. **CA directory and CA generation** — creates the CA directory (`os.MkdirAll` with `0700`), then creates a new Certificate Authority via `pkg/cert.Manager` with `LoadExistingCA: false`
5. **Internal mTLS certificate** — if separated certificate architecture is configured, generates the `cfgms-internal` certificate used for gRPC-over-QUIC inter-component communication
6. **Config signing certificate** — in cluster mode, generates the `cfgms-config-signer` certificate used to sign cfgs distributed to stewards (4096-bit RSA key). On a single node `--init` does not create it: the first server start creates it in the configured secret store
7. **RBAC store initialization** — initializes default permissions, roles, and subjects via `rbac.NewManagerWithStorage()`
8. **Init marker written last** — the `.cfgms-initialized` marker is the final step. If any earlier step fails, no marker is written, and the installation is not considered initialized
9. **Admin credential bundle** — issues the admin mTLS client certificate and writes the bundle to the platform-default path (`/etc/cfgms/admin.bundle.yaml` on Linux/macOS, `%ProgramData%\cfgms\admin.bundle.yaml` on Windows). If a bundle already exists at that path, issuance is skipped (idempotent). The bundle is the operator's credential for all subsequent REST API access

Server certificates (for the transport listener) are **not** created during `--init`. Those are generated during normal startup by the transport subsystem, which knows the specific certificate names and file paths it requires.

#### The `.cfgms-initialized` marker

The marker is a JSON file named `.cfgms-initialized` placed in the CA directory. It records:

- `version` — marker format version (for future migration)
- `initialized_at` — UTC timestamp of initialization
- `controller_version` — version of the controller binary that ran `--init`
- `storage_provider` — storage backend used (e.g., `flatfile`, `database`)
- `ca_fingerprint` — SHA-256 fingerprint of the generated CA certificate

The marker is written atomically using a temp file + rename pattern (`WriteInitMarker` writes to `.cfgms-initialized.tmp`, then renames). Placing the marker in the CA directory is intentional: if the CA mount is missing, both CA files and marker are absent, producing the correct failure mode on startup.

#### Rollback on failure

A `RollbackTracker` registers cleanup functions as initialization progresses. If any step fails, all registered cleanup functions execute in LIFO order (e.g., removing the CA directory that was just created). The tracker collects all rollback errors rather than stopping at the first failure.

#### Server startup init guard

On normal startup (without `--init`), the server checks for the marker before loading the certificate manager:

- **Marker present** — proceed with normal startup
- **No marker but CA files exist** — legacy installation from before the init guard was introduced. The server auto-creates a marker with `storage_provider: unknown-legacy` and the existing CA's fingerprint, then proceeds normally
- **No marker and no CA files** — refuse to start with `ErrNotInitialized`, directing the operator to run `controller --init --config <path>`

### Windows Data Tree Ownership (Issue #5220)

On Windows the CA private key, every issued private key and the root admin bundle live under `%ProgramData%\cfgms`. Unix file modes have no effect there, so the controller locks the tree itself with `security.AdoptAdminOnlyDir`:

- **Required owner:** `BUILTIN\Administrators` (or SYSTEM).
- **Required DACL:** protected from inheritance, granting access only to `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators`. `BUILTIN\Users` and other principals have no access.
- **Locked directories:** the fixed base `%ProgramData%\cfgms`, the certificate storage directory, the CA directory and the admin bundle directory.
- **Confined to the base:** locking rewrites the owner and DACL of every entry below a directory, so `certificate.ca_path`, its parent directory and the directory of `admin_bundle_path` must be absolute paths inside `%ProgramData%\cfgms`. A relative path, or one outside that base (for example a user profile or a shared folder), is refused with `ErrDataDirOutsideBase` before any directory is changed, and the controller does not start. Move such paths under `%ProgramData%\cfgms`.
- **When:** `%ProgramData%\cfgms` is locked on every controller start before the config file is located or read; the configured directories are locked before anything reads them, by `--init` before any key or bundle is written, and by `bootstrap-admin` before any operation reads the CA.
- **Adoption:** entries owned by an individual member of local Administrators (what Windows creates for an administrator's own files) are taken over and become owned by `BUILTIN\Administrators`; each adopted path is logged.
- **Fail closed:** an entry owned by any other principal is refused with `ErrUntrustedDirOwner`, never taken over, and the controller does not start. Linux and macOS are unaffected.

**Operators of existing Windows controllers:** until this change the CA key, issued private keys and the root admin bundle inherited the default `%ProgramData%` ACL and were readable by standard local users. Treat them as exposed: rotate the CA and every admin credential after upgrading.

### Normal Startup

After initialization, the controller starts normally. If required infrastructure is missing (no CA, no storage, no config), **the controller refuses to start and reports what is wrong** — it does not attempt to regenerate or self-heal.

1. **Load configuration** — Parse controller config file. Fail with clear error if not found
2. **Initialize storage** — Connect to durable storage backend. Fail if unreachable — the controller cannot operate without persistent storage
3. **Verify security** — Load existing CA, server certs, and signing cert. Fail if missing or invalid — never regenerate silently. **First start after upgrade (Issue #4864):** a single-node controller that predates the signing key store adopts its existing signing certificate and key into the configured secret store under the same serial, before it ensures any certificate. It adopts the serial it signs with today and, if a rotation overlap is open, the rotating serial; each must be issued by the controller CA, unexpired, carry the CodeSigning extended key usage and match its key. An empty signing cursor is seeded with the current serial, so the controller resolves `shared` mode on the serial stewards already pin and no re-enrollment or certificate push is needed. The controller then reads each adopted serial back from the store, compares it byte for byte with the local material, and only when the read-back matches and the mode is `shared` removes the local `key.pem` of each adopted serial and of every expired local signing certificate (`cert.pem` and metadata stay). Adoption is repeatable and safe if the process stops at any step; the next start completes it. When a certificate is refused, the controller logs a warning and records a `signing_identity_adoption_refused` audit event naming the serial and the reason (never key material), removes nothing, and keeps signing with its local key in `legacy_local` mode, retrying on the next start. Adoption failures never stop startup. A cluster does not use this path; it uses the cluster migration below
4. **Initialize RBAC** — Load permissions, roles, subjects from storage
5. **Start transport server** — Unified gRPC-over-QUIC server for the control and data planes (port 4433, mTLS). Serves control plane (heartbeats, commands, status) and data plane (cfg delivery, DNA sync) over multiplexed QUIC streams. **Exception — installer/steward-binary distribution:** steward binary payloads (both the controller push and the steward self-fetch, Issue #2833) transfer over the **HTTPS REST listener** (port 9080, step 9), not the QUIC transport — matching how installers and package managers are fetched everywhere and keeping large-file transfer off the control/data-plane streams. The QUIC transport carries control/data-plane messages, not binary payloads. Deployment consequence: a managed steward needs reachability to **both** port 4433 (QUIC) and port 9080 (HTTPS) on the controller — the "single port for everything" goal holds for the control+data plane, not for binary distribution
6. **Build the directory manager** (Issue #5431) — `NewServer` builds a `DirectoryProviderManager` over the controller's secret store and registers the Entra ID provider on it without calling `Connect` or `HealthCheck`. The provider holds no tenant: its OAuth2 provider has no default config and reads each CFGMS tenant's M365 connection from the secret store on every call, so a call for tenant X uses tenant X's credential and a tenant with no connection fails. The manager connects the provider lazily on first use, and provider calls go through `ExecuteProviderOp` so statistics move. With no secret store the registration is skipped with a warning and startup continues. The manager is closed on `Stop`. Active Directory is not registered.
7. **Start services** — Heartbeat monitoring, command publisher, registration handler, tenant manager, then the script job dispatcher and the script API relay handler (see [Script API relay](#script-api-relay))
8. **Start HA** (if clustered) — Begin contending for the cluster leadership lease (`pkg/lease`, ADR-031 Decision 5) against the shared database, and begin self-registering this node in the shared controller-node registry (Issue #3763) so peers can resolve it for cluster-to-cluster delivery. `GET /api/v1/ha/nodes` and `GET /api/v1/ha/leader` converge once the node's own registration and lease-acquisition loops complete their first cycle — both are independent background loops with no cross-node log to replay.
9. **Start REST API and Web UI** — A single TLS HTTP server (port 9080) serves both the REST API and the embedded web UI from the same listener. Owned exclusively by `server.Server` (`httpServer` field); `controller.go` does not create a second instance. The web UI is embedded in the controller binary via `//go:embed all:dist` in the `web/` package — no separate server, no second port, no Node toolchain at runtime. A committed placeholder (`web/dist/index.html`) keeps `go build` self-contained; a real Vite build (`npm run build` inside `web/`) writes to `web/dist/app/`, which the controller prefers over the placeholder when producing a release binary. The placeholder carries the `CFGMS_DIST_PLACEHOLDER` sentinel: a binary built without a frontend build refuses to route `/` and logs the reason, rather than serving an empty shell as if it were the application. The SPA is served as a lowest-priority catch-all route: REST API (`/api/*`) routes always take precedence. In `ClusterMode` the TLS listener is configured with `ClientAuth = tls.RequestClientCert`: HA peers that present a client certificate will have it recorded in `r.TLS.PeerCertificates` for application-layer CN verification, while non-cluster API clients (operators, curl, stewards, browsers) that do not present a client certificate are accepted without modification
10. **Start workflow engine** — Begin processing scheduled and queued workflows

**Failure modes on startup:**
- Missing config file → error with expected paths
- Storage unreachable → error with connection details
- CA/certs missing → error explaining that `--init` is required
- CA/certs expired → error with expiry details and renewal instructions
- Storage schema mismatch → error with migration instructions
- Transport address conflict → error with port details and resolution steps

### Audit Sink Selection (ADR-033, Issues #4036, #4037)

The controller's audit store is a configurable sink, selected via `audit.sink` in
controller config (or the `CFGMS_AUDIT_SINK` environment variable override):

- **`local`** (default) — the storage provider's own durable audit store. Zero
  extra infrastructure: an operator who never touches `audit.sink` still gets
  audit logging. Carries the same adversary bound as ADR-004: a
  host-compromised controller holds the audit HMAC key (loaded from its own
  secrets store) and can rewrite history under this sink.
- **`worm`** — the recommended production option (ADR-033): every
  locally-sequenced audit entry is additionally shipped to an append-only
  WORM (S3-compatible) blob target, keyed so a second write to the same
  tenant/sequence key is refused. The local durable store remains the sole
  sequence authority — `WORMAuditStore` (`pkg/storage/providers/auditsink`) is a
  forward-only shipper layered over it, never a replacement `AuditStore`.

Resolution and, for `worm`, construction happen once, at composition time
(`features/controller/server/server.go:New`), before the RBAC manager and the
audit manager are constructed — RBAC builds its own internal `audit.Manager`
from a captured store reference, so the sink must be resolved (and, for
`worm`, `StorageManager.SetAuditStore` called) before that reference is taken,
or RBAC-sourced audit entries would silently bypass the WORM shipper.

#### `worm` sink configuration

`audit.worm` (or `CFGMS_AUDIT_SINK=worm` with the same keys under
`audit.worm`) holds the same shape as `storage.cluster.s3`: `bucket`
(required), `region`, `endpoint_url`, `prefix`, `access_key_id` /
`secret_access_key` (optional; the default AWS credential chain is used when
omitted). The blob store is constructed via
`blob.CreateBlobStoreFromConfig("s3", cfg.Audit.WORM)` against the existing S3
blob provider — there is no separate WORM-specific provider.

**Object Lock is an operator responsibility, not something this code path can
turn on.** `PutBlobIfAbsent`'s conditional write only prevents the
*controller's own code path* from overwriting an already-shipped key; it does
not stop a credential-holding attacker with full bucket permissions from
deleting or overwriting objects directly. True protection against that
requires the operator to (1) enable S3 Object Lock (governance or compliance
mode) on the target bucket, and (2) scope the controller's IAM credentials
without `s3:PutObjectRetention` / `s3:BypassGovernanceRetention`. Neither step
is something the controller can enforce from inside the process.

At startup the controller probes the configured bucket once
(`S3BlobStore.ProbeObjectLock`, via the optional `blob.ObjectLockProber`
capability) and logs an `"Audit sink selected"` line reporting the result:

- **Object Lock confirmed on** — logged at `Info`; the strong bound applies.
- **Object Lock confirmed off**, or **could not be verified** (e.g. the
  credentials lack permission to read the bucket's Object Lock configuration,
  or the probe call fails for any other reason) — both logged at `Warn`,
  naming the reduced bound plainly: entries are write-once against the
  controller's own code path only, and a credential-holding attacker can
  still delete or overwrite them. Neither `Warn` case is worded as the strong
  bound.

The probe outcome never blocks or fails controller startup in any of the
three cases — fail-closed on sink misconfiguration was explicitly rejected
(Epic #4033); it only changes what is logged.

#### Buffer-then-flush on WORM outage (Issue #4039)

A `PutBlobIfAbsent` failure while shipping a locally-committed entry (e.g. the
bucket is temporarily unreachable) never blocks or fails the caller and is
never a permanent gap: the local write already durably committed — the local
store remains the sole sequence authority — and a pending marker (the entry ID
only, never audit content) written *before* the local append survives the
failed ship. A background reconciliation loop retries every pending marker
once the WORM target is reachable again, on a fixed **30-second** interval
(not operator-tunable in this story; a follow-up can expose it if needed).

The marker store is a genuinely local filesystem directory, separate from the
(possibly unreachable) WORM blob target, so it stays writable precisely during
the outage this design exists to survive. It needs no extra infrastructure:
it defaults to `<DataDir>/audit-worm-pending`, overridable via
`audit.marker_root`, matching the `blob_storage.root`/`<DataDir>/installers`
precedent used for installer artifacts. If the marker store is not writable at
controller startup, startup fails closed with a named error — the marker
mechanism is what makes "an entry is never silently dropped" true, so running
the `worm` sink without a working marker store would silently degrade shipping
back to best-effort with no crash-safety.

The design resolves each pending entry by asking the one authority that always
knows the truth — the local store itself, via `GetAuditEntry` — rather than
inferring from a timestamp window or a persisted high-water mark that can
drift from reality. This is why it is provably correct rather than
probabilistic, and why it replaces those two earlier candidate designs
entirely rather than layering on top of either. Per-tenant entries are **not**
guaranteed to be appended in non-decreasing `Timestamp` order — `Timestamp` is
assigned before an entry is queued and `SequenceNumber` is assigned later,
whichever asynchronous write actually dequeues it first — so the design
deliberately never inspects `Timestamp` at all, only entry ID and
`SequenceNumber`.

**Accepted residual risk, unchanged from the `local` sink's default bound
(ADR-033):** an entry that has committed locally but not yet shipped to WORM
is, for the duration of that buffered window, rewritable by a
host-compromised controller exactly like every entry under the `local` sink —
the WORM guarantee only applies once an entry is actually flushed. This is a
deliberate, accepted consequence of never blocking or failing a caller on a
WORM outage (the founder explicitly rejected a fail-closed alternative), not
an oversight.

**Not a new loss window:** if a marker is written but the process crashes
before the local append it precedes ever commits, reconciliation correctly
discards that marker once it observes `business.ErrAuditNotFound` for an entry
ID that is not in flight — no `SequenceNumber` was ever consumed, so nothing
is missing from the chain. This is the same pre-existing loss window
`pkg/audit.Manager`'s in-memory write queue already has today (a crash before
its drain loop writes a queued entry loses that event, with or without this
design) — not a new gap introduced by the marker mechanism.

An unrecognized `audit.sink` value fails startup, naming the valid values.

`pkg/storage/interfaces.StorageManager.SetAuditStore` wires a replacement
audit store after construction. It is called exactly once, for the `worm`
sink, to install the `WORMAuditStore`-wrapped store before anything else reads
`GetAuditStore()`.

### Cluster-Atomic Config Writes (Issue #5550)

Read-modify-write and create-if-absent on a `ConfigStore` go through the shared helper in `pkg/storage/interfaces/config` (`AtomicUpdate`, `CreateIfAbsent`, `ClusterAtomic`). With the database provider it uses `CompareAndSwapConfig` with bounded retry. With flatfile (the default) it serializes goroutines in one process through the shared `pkg/atomicfile` queued lock (`atomicfile.QueuedLockFile`), an in-process per-key queue in arrival order, and processes on one host through an OS advisory lock (`flock` on Unix, `LockFileEx` on Windows, via `atomicfile.LockFile`) on a persistent per-key lock file in `.atomic-locks` in the store's own directory (mode 0700 directory, 0600 files). Only the goroutine at the head of the queue takes the OS lock. The kernel releases the lock when the holder process exits, so there is no stale-lock steal, and lock files are never deleted. A waiter fails closed with `timed out waiting for atomic-update lock` after 5 s without progress (the holder ahead of it has not released); waiting behind holders that keep releasing is not a timeout. A cancelled context, a timeout or a missing lock directory (`ErrNoAtomicLockDir`) returns an error and writes nothing. This serializes processes on one host only. SOPS `CompareAndSwapSecret` on a flatfile store uses the same queued lock on a persistent per-key lock file in `.cas-locks` in the store's root, with no stale steal. A waiter fails closed with `timed out waiting for compare-and-swap lock` after 5 s without progress.

Multi-node controllers therefore require the database provider for the domain claim, credential issue and reveal, and directory membership. Whether the controller is a multi-node cluster is decided from configuration (`ha.mode: cluster`), never from the live peer count; with any other provider those operations return `ErrNotClusterAtomic` and never proceed, and the controller logs one startup warning.

### Degraded-Mode Visibility

A deployment may run with declared-optional storage capabilities absent. Optionality is a legitimate design choice — a subsystem can declare a store as optional (`interfaces.RequirementOptional`) when it degrades gracefully without it, rather than failing composition. Silence about such gaps is not: every declared-optional store that composes absent is surfaced, not left for an operator to discover at request time.

As of this writing, every subsystem-declared store requirement in the controller (including push-resumption's `PushStore`, guaranteed across all deployment shapes since Issue #3402) is `RequirementRequired`, so no capability is currently absent-by-design. The mechanism below is exercised by future subsystems (registration, workflow-trigger — epic #3406) that may declare optional dependencies; the example fields are illustrative.

**At startup**, every absent optional capability is logged once at `WARN` level with four fields:

| Field | Example |
|-------|---------|
| `capability` | `ExampleStore` |
| `subsystem` | `example` |
| `provider` | `flatfile` |
| `consequence` | `Example feature is degraded — <functional impact> (provider: flatfile)` |

An operator who watches the startup log can see exactly which features are degraded and why, without querying an endpoint.

**At runtime**, the same information is available through `GET /api/v1/ha/status` (requires the `ha:read-status` permission). The response includes an `absent_capabilities` array: empty when all declared optional capabilities are present, or one entry per absent capability otherwise. Each entry carries the same four fields logged at startup.

```json
{
  "node_id": "ctrl-01",
  "is_leader": true,
  "mode": "single_server",
  "health": "healthy",
  "absent_capabilities": [
    {
      "capability": "ExampleStore",
      "subsystem": "example",
      "consequence": "Example feature is degraded — <functional impact> (provider: flatfile)",
      "provider": "flatfile"
    }
  ]
}
```

**Fixable vs. by-design absence**: every entry names the running `provider`. If the consequence is unacceptable, the operator can switch to a provider that supplies the capability. If the absence is intentional for this deployment shape, the entry is informational only — it does not affect the `health` field or block any operation.

**Computation**: the capability set is evaluated once at composition time (`features/controller/server/server.go:New`), not per request. The result is stored in the API server and served verbatim.

**Access control**: `absent_capabilities` is part of the administrative status surface. Unauthenticated callers and callers without `ha:read-status` receive `401` before the handler runs; the capability detail is never included in error responses.

### Node Management

The controller is a self-sufficient application — it creates its own directories, certificates, and storage during `--init` and runs without external dependencies beyond the OS. For quick-start and development, no steward is needed.

For production fleets, a steward runs alongside the controller on each node. The steward manages node-level infrastructure via its convergence loop, while the controller focuses on fleet operations.

| Responsibility | Owner | Examples |
|----------------|-------|----------|
| OS packages | Steward | `git`, `sops`, system updates |
| System directories | Steward | `/etc/cfgms/`, `/var/lib/cfgms/`, `/var/log/cfgms/` |
| Firewall rules | Steward | Ports 8080/TCP, 4433/UDP |
| OS service management | Steward | systemd unit, service restart on failure |
| Controller config file | Steward | `/etc/cfgms/controller.cfg` |
| CA and certificates | Controller | Generated during `--init`, managed in-memory |
| RBAC and tenant data | Controller | Stored in durable storage backend |
| Fleet registry | Controller | Steward registrations and heartbeats persisted in `StewardStore` — survives controller restarts (Issue #663) |
| Steward tags | Controller | Operator-assigned tags persisted in `tagstore.Store` (`features/controller/tagstore`): the SQLite file of a single node, the shared PostgreSQL database of a cluster — survives controller restarts and DNA refreshes (Issue #2542) |
| Storage backend | Controller | Flatfile + SQLite (default) or PostgreSQL (production scale) operations |
| Fleet orchestration | Controller | Config distribution, steward registration, workflows |

See [Single Controller Deployment](../deployment/single-controller/walkthrough.md) for the deployment guide and [ADR-002](decisions/002-steward-bootstrap-for-controllers.md) for the architectural decision.

### Normal Operation

The controller runs several concurrent activities:

```
┌───────────────────────────────────────────────────────┐
│                  Controller                            │
│                                                        │
│  ┌────────────────────┐  ┌─────────────────────────┐  │
│  │ Fleet Management   │  │ Workflow Engine          │  │
│  │ (steward comms)    │  │ (cloud/SaaS automation) │  │
│  └────────────────────┘  └─────────────────────────┘  │
│                                                        │
│  ┌────────────────────┐  ┌─────────────────────────┐  │
│  │ REST API           │  │ Orchestration           │  │
│  │ (admin interface)  │  │ (multi-node operations) │  │
│  └────────────────────┘  └─────────────────────────┘  │
│                                                        │
│  ┌────────────────────┐  ┌─────────────────────────┐  │
│  │ Identity & Auth    │  │ Monitoring & Reporting  │  │
│  │ (certs, RBAC)      │  │ (fleet visibility)      │  │
│  └────────────────────┘  └─────────────────────────┘  │
│                                                        │
└───────────────────────────────────────────────────────┘
```

### Shutdown

1. Stop the health and alert services, the terminal sessions (live shells close and their recordings are completed), the workflow engine and the triggers
2. Stop the HA manager
3. Record the shutdown in the audit log and write out the queued audit entries
4. Stop the control plane and data plane and close the transport server (gRPC-over-QUIC). This is how a steward learns of the stop: closing the transport server sends every connected steward a connection close, and a steward that receives it starts to reconnect at once. There is no separate notice before it. A steward that the close does not reach notices the stop at its QUIC idle timeout. Stewards continue operating independently until they are connected again
5. Stop the command, heartbeat and job services, the background sweeps and syncs and the signing services, and close their stores
6. Close the REST API server, then the main storage
7. Exit

## Cfg Management

The controller is the authoring and distribution point for steward cfgs. It does not apply cfgs itself — stewards do that.

### Cfg Lifecycle

```
Author → Validate → Store → Distribute → Monitor Compliance
```

1. **Author** — Cfgs are created or updated via the `cfg` CLI (`cfg config upload`), the administration web UI, a GitOps webhook, or workflow output. All sources write through the same ConfigStore — there is no separate "fast path".
2. **Validate** — Controller validates cfg syntax, module references, and tenant scoping before accepting. Validation is part of the write path; an invalid cfg never lands in storage.
3. **Store** — Cfg is persisted in durable, version-controlled ConfigStore. Every change is a new version with full audit trail.
4. **Distribute** — A successful `ConfigStore` write inside `SetConfiguration()` triggers automatic distribution via a service-level callback (Issue #1521, Option A). The callback is registered at server startup (`server.go`) and invokes `push.Fanout()` scoped to the tenant from the write context. Distribution is fire-and-forget: `SetConfiguration()` returns without blocking on fanout completion. Cfgs are signed with the controller's signing certificate so stewards can verify authenticity. Note: debounce (burst-save absorption) and per-steward targeting evaluation are tracked as follow-on stories. A change that sends no command (a git sync import, an edit of an inherited level), or whose command never arrives, reaches each affected steward at its next scheduled convergence run: the steward names the content identifier of the cfg it holds, and the controller compares it with the effective cfg it would serve and sends that only when it differs. See [Scheduled Configuration Check](steward-operating-model.md#scheduled-configuration-check).
5. **Monitor** — Controller receives convergence results from stewards and tracks per-device compliance status. Operators view propagation via `cfg config deployments <id>`.

**Save = Deploy:** `SetConfiguration()` automatically triggers fan-out to all active stewards of the affected tenant via the registered `FanoutCallback`. `POST /api/v1/config/push` is retained as an explicit-override / force-push endpoint. See [system operating model — Save = Deploy](operating-model.md#save--deploy) for the cross-component view.

### Cfg Targeting

The controller decides which steward gets which cfg based on:

- **Direct assignment** — a cfg explicitly targets a steward by ID ✓ implemented (`config_service_v2.go`: per-steward config stored and retrieved by steward ID)
- **Group membership** — a cfg targets a group; all stewards in that group receive it ✓ implemented (tenant/group path used in inheritance resolution)
- **Tenant hierarchy** — cfgs inherit through every tenant on the root-to-leaf path. Depth 0 uses MSP policy, depth 1 client policy, and each depth 2 or deeper group policy. Matching cluster and role fragments are then applied before device configuration. See [Configuration Inheritance](../guides/configuration-inheritance.md#resolution-order).
- **Cluster membership** — a steward that belongs to one or more clusters (Hyper-V, SQL, etc.) receives an additional `cluster-policies/<clusterName>` config layer inserted after Group-level and before Device-level in the merge order ✓ implemented (`InheritanceResolver` cluster-policies cascade, Issue #2425)
- **Effective cfg** — the controller resolves inheritance and produces the effective cfg for each steward, merging all applicable layers ✓ implemented (`GetEffectiveConfiguration()`)
- **Tag-based targeting** — stewards can carry arbitrary tags (e.g., `ring=canary`, `role=web-server`, `region=us-east`); a cfg targets stewards by tag expression via role configs ✓ implemented (`roleConfigAdapter` in config_service_v2.go injects matching role fragments into `InheritanceResolver`, Issue #2546)
- **DNA-attribute matching** — a cfg can target stewards whose DNA attributes match a predicate (e.g., `os=linux`, `cpu_arch=arm64`) via role config selectors ✓ implemented (same role-policies cascade, Issue #2546). A `dna.<key>:<value>` term matches only selector-visible attributes — the keys in the steward's `host:*` fragment allowlist (`hostFactFragmentSpecs`). The directory-role facts `ad_pdc_emulator`, `ad_domain_controller` (Windows), `domain_joined` and `domain_name` are in `host:os`, so `dna.ad_pdc_emulator:true` or `dna.ad_domain_controller:true` targets the PDC emulator or every domain controller; on the osquery source path `host:os` is built from osquery state and these keys are absent

**Deployment rings:** see the Deployment Rings section below for the v1 mechanism. Operator-tagged phased rollouts using separate cfgs are still supported alongside rings.

### Cluster-Policies and Role-Policies Cascade

Stewards receive additional configuration layers beyond the tenant hierarchy: cluster membership adds a `cluster-policies/<clusterName>` layer, and matching role configs add a `role-policies/<roleName>` layer. Both are applied by `InheritanceResolver.ResolveConfiguration()` after the tenant hierarchy and before device-level config.

**Merge priority order (lowest → highest):**

| Level | ConfigKey namespace | Source |
|-------|--------------------|-----------------------|
| MSP | `msp-policies/global` | Tenant hierarchy root |
| Client | `client-policies/<tenantID>` | Tenant hierarchy |
| Group | `group-policies/<tenantID>-groups` | Tenant hierarchy |
| **Cluster** | **`cluster-policies/<clusterName>`** | **Cluster membership (DNA attributes)** |
| **Role** | **`role-policies/<roleName>`** | **Selector match (DNA + controller tags)** |
| Device | `stewards/<stewardID>` | Device-level override |

A device-level resource always wins. A role resource overrides cluster-policies for the same resource name. A cluster resource overrides group-level defaults.

**Sourcing cluster membership:** the cluster registry is derived from steward DNA attributes that the steward sends at the end of a convergence run when they changed (`converge_interval`, default 30 min). A steward that carries `cluster:<clusterName>.*` DNA attributes is recorded as a member of that cluster. Membership is **eventually consistent**: a steward joining or leaving a cluster can take one convergence interval, plus the run and the reads after it, before `ResolveConfiguration` reflects the change.

**Authoring cluster-policies configs:** use the existing config-push path (`cfg config upload`) to store a `ConfigKey{Namespace: "cluster-policies", Name: "<clusterName>"}` document for the cluster's tenant. The resolver looks up this document automatically for every member steward. For migrating a single resource from device scope to cluster scope, the `move_resource_to_cluster` workflow step is the production path: it reads both docs, writes the resource into `cluster-policies/<clusterName>` via the raw `ConfigStore` (no service-layer equivalent exists for that namespace), and then removes it from `stewards/<stewardID>` via `ConfigurationServiceV2.SetConfiguration` (the validated + fan-out path). The cluster-first write order is the recoverability contract — a crash between the two writes leaves the resource in both docs, and re-running the step detects this and completes the device-side removal without re-writing the cluster doc. Manual `cfg config upload` authoring of whole cluster-policies documents remains the path for bulk cluster-scope changes.

**Accountable-authority reconciliation (Issue #2704):** the controller exposes `GET /api/v1/clusters/{name}/reconciliation` as the **single accountable authority** that reconciles the declared clustered resources (sourced from `cluster-policies/<clusterName>`) against the actual cluster registry (derived from steward DNA). For each declared resource the endpoint produces one of four classifications:

| Status | Meaning |
|--------|---------|
| `present-with-live-owner` | Resource exists in the registry and its owner steward is not `lost` and has a heartbeat within the last 60 s, or within the last 90 s when it is taken from the durable record. Healthy. |
| `declared-but-missing` | Resource declared in `cluster-policies` but no steward has published a `resource_owner.<role>` DNA attribute for it (create-coverage gap). Non-owner stewards' compliant-by-delegation abstain is **not safe** for this resource. |
| `orphan-dead-owner` | Registry entry exists but the owner steward is `lost`, or its last heartbeat is older than 60 s (`DeadOwnerStaleThreshold`, matching the 3-missed-heartbeat offline timeout from epic #1664). For a heartbeat taken from the durable record (another node received it, or this node before it restarted) the limit is 90 s, because a node writes heartbeats to the record at most every 30 s. Resource is orphaned. |
| `split-brain` | Two or more cluster members report different `resource_owner.<role>` values for the same role. All distinct claims are listed in `all_owner_claims`. |

Non-healthy statuses surface as `health.Alert` entries (critical for missing/split-brain, warning for dead-owner) and `health.ComponentHealth` entries in the response. Detection is on-demand (no background poll): the endpoint scans the current DNA snapshot and config store on each call.

**Workflow-driven `ha_role` writes (Issue #2667):** the `set_ha_role` workflow step is the first production writer of a resource's `ha_role` field via the workflow engine. It reads the target steward's device-scope config document (`stewards/<steward_id>`), locates the named `hyperv.vm` resource, and merges `{cluster_name, resource_group_name}` into its `ha_role` block. The write goes through `ConfigurationServiceV2.SetConfiguration` — the same validated + fan-out path as every other device-scope write — ensuring `ValidateConfiguration` runs and the registered `FanoutCallback` (Save = Deploy) fires an immediate push to the steward.

**No-op for non-clustered stewards:** when a steward has no cluster membership, the cluster-policies step is skipped entirely. The `EffectiveConfiguration` output is byte-identical to before this cascade level was introduced, verified by regression tests.

**FC-cascade config invariant (Issue #3107):** every `hyperv.vm` resource that carries an `ha_role` block — making it a clustered failover-cluster VM role — and every `hyperv.cluster` resource MUST reside in `cluster-policies/<clusterName>`, never in device scope (`stewards/<stewardID>`). This is not a soft convention: `GetClusterDeclaredResources` (the sole source for `Reconcile`'s declared set) reads **only** from `cluster-policies/<clusterName>`. A clustered resource that remains in device scope is **silently absent** from `Reconcile`'s input — it is never classified as `declared-but-missing`, `orphan-dead-owner`, or `split-brain`; the reconciliation machinery simply cannot see it. This means device-scope clustered declarations are not flagged as errors — they are silently unreconciled.

The `promote-hv-role` workflow (epics #2657/#2807, stories #2667–#2671) is the canonical and exclusive creation path for clustered `hyperv.vm` resources since those epics shipped. Every promotion terminates with the `move_resource_to_cluster` step, which atomically relocates the resource from `stewards/<stewardID>` to `cluster-policies/<clusterName>` with a cluster-first write order (the cluster doc is written before the device doc is updated, so a mid-flight crash leaves the resource in both docs rather than neither; re-running the step completes the device-side removal without re-writing the cluster doc). There are no backlog scattered declarations to migrate: the fleet has been greenfield on this invariant since the epics shipped. Operators authoring clustered resources directly (outside the workflow) must use `cfg config upload` targeting `cluster-policies/<clusterName>` from the start — never the device-scope `stewards/<id>` path.

### Role-Policies Namespace (Issues #2543, #2546)

The `role-policies` ConfigStore namespace stores **role configs**: named objects that couple a selector expression with a `StewardConfig` fragment. During config resolution the resolver evaluates all role configs for the tenant, selects those whose selector matches the target steward's DNA + controller-stored tags, and merges the fragments into the effective config after cluster-policies and before device config. Authoring is handled by the `/api/v1/roles` REST endpoint and the `cfg role` CLI verb. Tag and role edits push the new effective config to affected stewards: adding or removing a steward tag that changes its tag set, and creating, replacing or deleting a role config, each record a durable `sync_config` command and trigger a config sync (the same delivery path as a config upload) for every affected steward — the tagged steward, or the stewards in the role's tenant that match the selector of the new or of the replaced/deleted role. A role edit reaches the matching stewards of every controller node: a steward that is not connected to the editing node is matched by the DNA stored last and its tags, and its command is forwarded to the node it is attached to. The commands of a role edit are recorded together and then sent in the background, so the response does not wait for the sends. A deregistered or revoked steward gets no config sync from a role edit. A steward for which the node cannot evaluate the selector, for example because its stored DNA cannot be read, gets none either, and the node logs one WARN with the number of such stewards; it fetches the change at a later scheduled convergence run, when its configuration can be resolved. A failed delivery is logged and left pending; it does not fail the tag or role request. An inherited tenant policy edit sends no `sync_config` to the stewards of descendant tenants; they fetch the new effective config at their next scheduled convergence run ([Scheduled Configuration Check](steward-operating-model.md#scheduled-configuration-check)).

**Role config object shape:**

```json
{
  "name":      "github-runners",
  "tenant_id": "acme/ops",
  "selector":  "os:windows tag:github-runner",
  "fragment":  { "resources": [] },
  "created_at": "2026-07-13T00:00:00Z",
  "created_by": "ops-admin"
}
```

- `name` — unique within the tenant; alphanumerics, hyphens, underscores, and dots only.
- `selector` — standard fleet selector expression parsed by `features/controller/fleet/selector.Parse`; stored verbatim. Validated at author time; an un-parseable selector, or one that carries a tenant path, is rejected with 400.
- `fragment` — a partial `StewardConfig`; no steward ID is required. Fields that are empty or zero-valued in the fragment are not merged (the field retains the value from the lower-priority layer).

**ConfigKey:**

```
ConfigKey{TenantID: "<tenant>", Namespace: "role-policies", Name: "<roleName>"}
```

**Authoring:** `POST /api/v1/roles` (requires `role:write`), `GET /api/v1/roles` / `GET /api/v1/roles/{name}` (requires `role:read`), `DELETE /api/v1/roles/{name}` (requires `role:write`). Cross-tenant authoring is rejected with 403. See `cfg role --help` for CLI usage.

**Resolution:** `InheritanceResolver.ResolveConfiguration()` applies matching role fragments between cluster-policies and device-level config (Issue #2546). The `roleConfigAdapter` in `config_service_v2.go` lists all `role-policies` entries for the tenant, parses each selector via `features/controller/fleet/selector.Parse`, and returns the matching fragments sorted alphabetically by name. Multiple matching roles merge in that order; later names override earlier ones for the same resource. A role entry that is malformed, or whose stored selector does not parse, is skipped with a WARN. The DNA that decides a role or the steward's own cluster policies is the live one for a steward connected to this node, and the one stored last for any other steward, because the registry entry that a node loaded at its start can be older; the entry decides when none is stored. A role-provider error (the role configs, the steward's DNA or its tags cannot be read) fails the resolution: a failed read never yields a configuration without the role layer. For a steward that the node knows only from its durable record, two more cases are errors: no DNA attributes of it are stored and its tenant has a cluster policy or a role that the DNA decides (`errStewardDNAUnknown`), and a role whose other terms match it selects by tag (`tag:` or `dna.tags:`) on a node without a tag store (`stewardTagsKnown`). A pull is then answered `codes.Internal`, so the steward keeps the configuration in force.

A role applies to stewards of its own tenant only, so its selector takes no tenant path and `POST /api/v1/roles` refuses one. Git sync into `role-policies` refuses such a role file too: nothing is stored, a role already stored under that name is kept, and the refusal is logged with a WARN and audited as `git_sync_config_refused`. A stored role config whose selector carries a path applies only when the last path segment is the role's own tenant. With any other path it matches no steward: resolution skips it with a WARN and continues, and the read routes and `cfg role ls` / `cfg role show` report it as not applied, with the reason. A stored role config whose selector does not parse is treated the same way: it matches no steward, resolution skips it with a WARN, and the read routes and both commands report it as not applied, with a fixed reason that holds no part of the selector. The usual cause is a term that takes one value (`name`, `os`, `platform`, `arch` or the same `dna.<key>`) given more than once: `selector.Parse` refuses that for every caller, and no value replaces an earlier one. The rule for a new selector is `service.ParseNewRoleSelector`, the rule for a stored one `service.ParseRoleSelector`. A resource that leaves the resolved configuration this way is no longer enforced; what is already on the host is not removed.

### Directory Authority, Domain Registry and Owner Immutability (Issue #5551)

Per-object directory fragments (`directory_user:<guid>`, `directory_group:<guid>`) become entities named `directory:<domain>/user:<guid>` and `directory:<domain>/group:<guid>`. The domain is a claim made by the steward in the fragment payload (`directory_domain`), so it is honoured only for the one steward entitled to make it.

**Declaration shape.** A domain controller declares its domain in its **own device-level cfg**:

```yaml
resources:
  - name: corp-domain
    module: activedirectory.domain
    config:
      domain: corp.example.com   # DNS name; normalized to lowercase, no trailing dot
```

**Config validation (one shared check).** `ConfigurationServiceV2` runs the same validation on `SetConfiguration` (which the config push handler calls), `BatchSetConfigurations` and `ValidateConfig`, and the role-config create handler runs the static part for role documents. Errors name the field and never name another tenant. It rejects:

- an `activedirectory.*` resource at any non-device level (tenant, group, role): `resources[i].module`;
- a `password`, `password_profile` or `initial_password` field, at any depth, in an `activedirectory.*` or `m365-entra-*` resource: `resources[i].config.<path>`;
- a resource named `directory_user` or `directory_group` (reserved for the fragment kinds);
- a malformed `domain` (not a DNS name), and a domain another tenant already owns.

**Domain registry.** Saving a device cfg that declares a domain records the owning tenant in the config store under namespace `directory-domains`, name `<normalized domain>` (tenant segment `_global`, because config stores reject an empty tenant). The first tenant creates the entry with `CreateIfAbsent`; later declarations by the same tenant add a declarer; a different tenant's save is rejected. The entry lists the stewards that declare the domain and is released when the last one drops it (cfg edited or deleted). Atomicity is the shared config-store helper's: cluster-atomic only on a store that supports conditional writes.

**Resolving a rejected declaration.** The first save wins. A tenant whose declaration is rejected with `DIRECTORY_DOMAIN_CONFLICT` must ask the owning tenant to remove its declaration (releasing the domain), or contact support. The error deliberately does not say who owns it.

**Verifier.** `DirectoryAuthority.IsDirectoryAuthority(peer, domain)` is true only if (a) the registry owner of the domain is the tenant the peer is registered under (from the mTLS-verified peer identity), and (b) the domain is declared in the peer's **own effective cfg** (resolved by the same function that serves the steward its cfg). A same-tenant steward that does not declare the domain is denied. The writer asks once per peer and domain per delta batch. The `ad_pdc_emulator` fact only activates observation on a steward; it is never used for authorisation.

**Drop, never host fallback.** A directory fragment with no verifier, a denied peer, a malformed domain or a kind outside the taxonomy is **dropped**: counted, logged once per batch with sanitized values, and never written under `host:<peer>`. A steward fragment can only ever produce a `directory` authority, never `m365`. A directory fragment's `__entitygraph_edges` key is ignored (membership is the `member_of` attribute).

**Owner immutability.** For `directory` and `m365` subjects the owning tenant never changes on ingest, in both entity-graph providers. A write from a different tenant is rejected, logged as a security event naming both tenants, and recorded in the root (system tenant) audit stream as `entity_owner_conflict_rejected`. Host subjects are unchanged (a steward move still moves its entities).

**Domain release.** When the registry entry is released, the controller retracts the owning tenant's `directory:<domain>/...` entities, so the stale inventory is no longer visible and another tenant can then declare the domain and own new entities. A release whose retraction did not finish is completed before any new claim of that domain.

### Directory Membership Store and Change Log (Issue #5553)

`features/controller/directory` keeps every direct group membership (Active Directory and Microsoft 365) and logs every change. Membership is the `member_of` attribute of user and group fragments; it is not stored as graph edges. State is derived on the controller from verified AD fragments (`MembershipSink.ApplyBatch`) and from the M365 collector (`MembershipSink.ApplyGroup`) and is durable through `ConfigStore`, whichever provider backs it.

**Nothing is dropped.** Every change is logged for every group, managed or not: there is no filter, sampling or cap. A batch that changes more than 10,000 memberships still applies and logs all of them, and also emits a warning event naming the tenant and peer (counts only). A source object whose `member_of` was cut off (`member_of_truncated`) is stored with that flag and a warning event; its missing entries are never treated as removals. Members that are not users or groups (computers, contacts, foreign security principals, devices, service principals, other) are stored and logged with their type, bare object id and display name; they are never managed objects.

**Layout.** All names are flat hashes, so they pass every provider's key validation; the real ids live in each value.

| Namespace | Name | Value |
|-----------|------|-------|
| `directory-membership` | `<h>-<NN>`: `h` is the first 32 hex of SHA-256 of `<authority>\|<group id>`, `NN` one of 64 shards chosen by a hash of the member id | the group's members in that shard |
| `directory-membership-by-member` | first 32 hex of SHA-256 of `<authority>\|<member id>` | that member's direct groups |
| `directory-membership-log` | `<h>-<sequence>`, tagged `group:<id>` and a month bucket `m:YYYY-MM` | up to 500 events; a full entry is immutable |
| `directory-membership-seq` | `<h>` | the group's current log sequence; its existence marks the group as observed |
| `directory-membership-peer` | first 32 hex of SHA-256 of the peer id | the peer's last verified authority |

Every update goes through `config.AtomicUpdate`. A batch groups its changes per shard and per by-member entry, so each touched entry is read and written once per batch; the write count is bounded by touched entries, not by members.

**Input validation.** Each `member_of` entry must be a bare object id (at most 64 characters of `[A-Za-z0-9._-]`) and is always joined to the peer's verified authority. An entry carrying an authority prefix, a `/`, a `:` or a control character is rejected and counted; the object's other entries still apply. The authority is supplied by the caller (the directory-authority verifier's answer for the peer) and is never recomputed from fragment contents.

**Tenant scoping.** The owning tenant of every key and log entry is the domain-registry owner of the verified authority. Removals use the registry owner of the peer's stored last-known authority, not the peer's current tenant, so a steward that moved tenant cannot write removals into another tenant's keys. Reads take the owning tenant of a group entity the caller has already authorised, and list cursors are opaque, stable, and bound to that tenant and subject.

**Change log.** An event records tenant, group and member entity ids, member type, `added` or `removed`, observed and recorded time, source (`directory:<domain>` or `m365:<guid>`) and, for AD, `reported_by` (the reporting steward). The first observation of a group is logged with `baseline: true`; `ListChanges` excludes baseline events unless asked. For AD, `observed_at` is the controller receipt time, or the steward-supplied time clamped to the 24 hours before receipt and never after it, so a compromised steward cannot backdate events.

**Retention.** A sweep under `lease.SingletonJob.RunIfLeader` (a background job, not a write serializer) deletes log entries whose newest event is older than 400 days (configurable). It lists only the month-bucket tags at or before the cutoff month, never the whole log namespace, then deletes the counters of groups left with no log entries and the last-known-authority entry of every deregistered peer.

**Multi-node.** Membership writes need a store that is atomic across controller nodes. In a multi-node cluster with a store that is not (anything but the database provider), every membership write fails closed with `ErrNotClusterAtomic` and nothing is written. There is no lease fallback; multi-node deployments use the database provider.

### Initial Credential Issue (Issue #5555)

The controller generates a one-time initial password for a declared
`activedirectory.user` resource and returns it to the requesting steward at the
moment the steward is about to create the account. The admin reveals it later
through the reveal API.

**RPC.** `IssueInitialCredential` is a unary RPC on the `StewardTransport`
service taking `resource_id` and `kind` (only `activedirectory.user`) and
returning `password`. It is unary on purpose: control-plane events pass through
the steward's offline queue, which persists to disk, and a secret must never take
that path. The RPC is excluded from payload logging (the unary access-log
interceptor records method, status code and duration only, and omits even the
error text for secret-bearing methods) and from tracing span attributes
(`IsSecretBearingMethod`).

**Admission.** Before the handler runs, the unary interceptor installed in
`Server.Start` applies the admission check of every steward call (see
[Control-Plane Admission](#control-plane-admission-issue-4930)): a revoked
certificate serial, or a steward whose record has a status that is not admitted,
is refused with `codes.PermissionDenied`, a lookup error with `codes.Unavailable`
(fail closed). A call without a client certificate is refused too, with
gRPC status code 16. A steward that is not admitted, or one whose
certificate was revoked (for example by credential rotation after a compromise)
therefore cannot collect a pending password, even though the credential service
returns the same pending password to that identity for the whole TTL. The
credential handler is wired only when a certificate manager is present; without
one the certificate serial cannot be checked and the RPC is `Unimplemented`.

**Authorization.** The steward is the verified mTLS peer; its tenant comes from
the fleet registry, never the request. The request is accepted only when
`resource_id` names an `activedirectory.user` resource in that steward's OWN
effective cfg, so another steward in the same tenant is refused. Every record is
keyed by (tenant, steward, resource), so a pending record can be replaced or
re-issued only to the peer that owns it. A refusal carries a fixed message; the
reason is logged server-side.

**Password.** `credentials.GeneratePassword` produces 24 characters from
`crypto/rand`, with at least one upper-case letter, lower-case letter, digit and
symbol, each chosen uniformly within its class. It is the one generator; the
in-process account path uses it too.

**Lifecycle (once per steward and resource id).**

| State of the record | Request outcome |
|---------------------|-----------------|
| none, or `expired`, or `pending` past its expiry | a new password is issued |
| `pending` | the same password is returned |
| `revealing` | refused: `already issued` |
| `revealed`, resource has a GUID binding (the account exists) | refused: `already issued` |
| `revealed`, no GUID binding (the create failed after reveal) | the old record is voided, a new password is issued, and a `credential_reissued` audit event is written |

**Storage.** The password lives in the secrets provider (SOPS), under the record's
tenant, in a secret named `credentials-initial_<steward id>_<resource id>_<record id>`.
The record (random 128-bit id, tenant, steward id, resource id, created, expires,
state `pending|revealing|revealed|expired`) is a config-store entry in the
`credentials` namespace. The password is never in the config store, DNA, logs,
audit events or error text. `features/controller/credentials.CredentialStore`
(`Put`, `Get`, `List`, `Claim`, `Delete`, plus `DeleteSecret`) is the interface the
reveal API and the in-process account path import; it does not depend on the RPC
handler. The GUID binding is read from the `credential-bindings` config namespace,
written by the account-creation path once the account has a GUID.

**Caps and rate limit.** At most 1,000 pending records per steward and per tenant;
over the cap the request is rejected. Each node admits at most 60 requests per
steward per minute, counted in memory.

**Expiry.** The TTL defaults to 72 hours (`directory.initial_credential_ttl`). A
sweep every five minutes runs under `pkg/lease.SingletonJob.RunIfLeader`
(`credential-expiry`). It moves a `pending` or `revealing` record past its expiry
to `expired`, deletes its secret, and writes a `credential_expired_unrevealed`
audit event (the account then exists with an unknown password). A `revealed`
record keeps its record, which is what refuses a second issue, and loses only its
secret.

**Cluster.** The RPC lands on whichever node holds the steward's stream; the
secrets and config stores are shared and there is no cross-node command. The first
issue uses `CreateIfAbsent` and every state move (re-issue, void, expiry, claim)
uses `AtomicUpdate`, so two concurrent issues return one password. In a multi-node
cluster with a config store that is not cluster-atomic the RPC fails closed with
`ErrNotClusterAtomic` (`Unavailable`) and writes nothing.

### M365 Tenant Inventory (Issue #5561)

The controller records each M365-connected tenant's users and groups in the entity graph without any steward involved. A collector (`features/controller/directory/m365_inventory.go`) runs under the `m365-inventory` background-loop lease (`lease.SingletonJob.RunIfLeader`, ADR-031 Decision 4), so in a cluster only the lease holder reads Graph; a follower's cycle does nothing.

- **Schedule.** Every `directory.m365_inventory_interval` (default 60m) per tenant. A tenant's first run after a start is offset by a stable per-tenant jitter of up to a quarter of the interval (at most 15 minutes).
- **Reads.** Through `DirectoryProviderManager.ExecuteProviderOp` over the registered Entra provider, with the tenant in the context so a run uses only that tenant's credential. Users, groups and each group's members are read page by page (999 per page, `@odata.nextLink`); one members call per page per group, and Graph's per-user `memberOf` is never called.
- **Writes.** One fragment per object (`directory_user:<id>`, `directory_group:<id>`), canonicalized and hashed exactly like steward DNA, written with `ReportObservations` under source `m365:<entra-tenant-guid>`, subject `m365:<guid>/user:<id>` or `/group:<id>`, no authenticated peer, and `owning_tenant` set by the controller to the CFGMS tenant being collected. Membership is not written as edges: each group's complete member set goes to the membership sink (`ApplyGroup`, Issue #5553), which logs added and removed members.
- **Manifest.** A per-tenant manifest of fragment id to hash, sharded into the 256 DNA buckets, is kept in the config store. A run writes only new or changed objects and retracts objects absent from a complete enumeration; an unchanged tenant, or a restarted controller, writes nothing.
- **Failure.** A Graph or authentication failure for one tenant records a bounded, sanitized error and flags the tenant stale; its previous inventory stays and nothing is retracted. Other tenants still run.
- **Shared Entra tenant.** If two CFGMS tenants name the same Entra tenant id, it is collected for neither and a security event naming both goes to the root admin audit stream. The owning tenant of an existing `m365` subject never changes on ingest (Issue #5551).

### Directory Reads Come From Stored DNA (Issue #5557)

The directory read API (`/api/v1/directory/...`) answers from stored state only: user and group objects from the entity graph (the same tenant-scoped read path as the entity routes, restricted to the `directory` and `m365` authority types so host-local users never appear) and membership from the directory membership store. No handler calls a steward or Microsoft Graph, so a read never triggers a sync and never waits on one; every object reports `last_observed` and `stale` so a reader can see how old the answer is. Tenant scoping is in the handler: a by-id read of another tenant's object is a `404`, and the membership store is read with the owning tenant of the entity the caller was already allowed to read.

### M365 Declared-Resource Convergence (Issue #5562)

The controller converges the `m365-entra-user` and `m365-entra-group` resources a tenant declares, without any steward involved. The loop (`features/controller/directory/m365_converge.go`) is hooked to the inventory collector (`M365Inventory.AttachConvergence`) and runs per tenant after that tenant's inventory pass, inside the same `m365-inventory` lease run, so it executes on the lease holder only and its cadence is `directory.m365_inventory_interval`. A revert of a direct M365 change can therefore lag by up to one interval.

- **Declared set.** The tenant's effective cfg from `ConfigurationServiceV2.GetEffectiveConfiguration(tenant, "")`, restricted to resources whose module is `m365-entra-user` or `m365-entra-group` (controller-kind, in the credentialed M365 set).
- **Mode.** `stewardtypes.EffectiveDriftMode` over the tenant's effective cfg, per module. `monitor` records a drift-diff observation and never calls `Set`; `apply` calls `Set` for drifted resources and audits the write.
- **Module instances.** `CreateTenantModuleInstance(ctx, module, tenant)`, the call `Engine.executeTaskStep` makes, so credential issuance and the execution-tenant check apply per tenant. The loop reads with `Get`, compares only declared attributes, and `Set`s only when they differ; it passes `managed_fields` so nothing else is written, never passes `groups`, and has no delete path.
- **Binding.** A resource binds to the Entra object id (config store, namespace `m365-converge-bindings`). An unbound existing object needs `adopt: true`; a bound resource whose UPN or name resolves to another object id is refused. Bound object ids answer `DeclaredSet.IsDeclared`, which sets `managed` on inventory records.
- **Outputs.** Drift-diff observations under the object's `m365:<guid>/user:<id>` or `/group:<id>` subject with the cfg resource id in the payload; a per-tenant outcome document (`m365-converge-status`); and an audit event per write (actor `controller`, resource id = the cfg resource name).
- **Steward cfg filter.** `GetConfiguration` — the function that builds the cfg delivered to a steward — drops every controller-kind resource (`dropControllerKindResources`). A steward cfg for a tenant declaring `m365-entra-*` resources contains none of them, so they never reach a steward's resource-failure path. The controller's own effective-config reads keep them.

### Apply-Outcome Audit (Issue #5564)

Every steward write that a module names as auditable is traceable to the cfg resource that declared it. A module that performs named writes (the Active Directory module's `create_user`, `set_user_enabled`, `add_group_member` and the rest) reports each completed write to the executor through the optional `modules.OperationReporter` interface; the executor puts one `ApplyOutcomeRecord` per write on the config-applied event with `operation` set and `changed = true`. A module that reports nothing leaves both fields empty.

`Server.ingestApplyOutcomes` (`features/controller/server/apply_outcome_audit.go`) emits an audit event for a record only when all of these hold:

- `changed` is true and `operation` is listed in `security.audit_operations` of an approved bundle manifest of the record's module (`ModuleSecurity.AuditOperations`, read from the module cache).
- The record's resource id and module are declared in that steward's **own** effective cfg: the controller resolves the steward's registered tenant, requires the `config_version` the steward reported to equal the version it serves, and reads the cfg through `ConfigurationServiceV2.GetEffectiveConfiguration`. A record that fails this, or any report whose declared set cannot be established, is dropped and logged, never audited.

The event is recorded under the steward's registered tenant (never a tenant the steward supplies), with resource type = the module reference (e.g. `activedirectory.user`), resource id = the cfg-declared resource id (never a live host name), action = the operation, result `success` for an `applied` outcome and `failure` otherwise, and the steward id as actor. Details hold only `module`, `config_version` and `status`: no cfg field values, no passwords, no error text. Operator-initiated pushes are audited separately; M365 writes are audited by the convergence loop itself.

## Deployment Rings

Deployment rings are a fleet-wide governance mechanism that controls which steward binary version reaches which stewards, in what order. The controller declares an ordered, named ring set; ring membership is declared in controller config only (no write path exists for stewards or operators to self-assign rings); and config delivery applies the ring's `desired_version` to stewards per their controller-config membership.

### Ring Configuration

Rings are declared in the controller config under `deployment_rings:`. Example with the four default rings:

```yaml
deployment_rings:
  fallback_ring: default          # ring used for stewards with no/invalid ring attribute
  rings:
    - name: pre-release           # name must match ^[a-z][a-z0-9-]{0,31}$
      desired_version: "v0.6.0"   # version targeted at this ring; empty = no override
    - name: early
      desired_version: "v0.5.21"
      soak: 24h                   # Story S3: minimum soak before promotion
      halt_threshold: 0.05        # Story S3: error-rate threshold that halts promotion
      concurrency_limit: 10       # Story S3: max simultaneous upgrades in this ring
    - name: default
      desired_version: "v0.5.20"
    - name: stable
      desired_version: "v0.5.19"
```

When `deployment_rings:` is absent from controller config, the default four-ring set is applied automatically: `pre-release → early → default → stable`, with `default` as the fallback ring.

**Validation at startup:** ring names must be non-empty, unique within the set, and match `^[a-z][a-z0-9-]{0,31}$`. The `fallback_ring` must name a declared ring. Invalid config causes a startup error.

### Steward Ring Subscription

A steward's ring membership is declared in controller configuration only. There is no steward-facing or CLI write path for ring assignment — no `cfg dna set ... deployment_ring` command exists or is planned. Ring assignment is controller-config-only: set `deployment_ring` for a steward by authoring the appropriate controller config document and reloading or restarting the controller.

### Ring-Resolved Config Delivery

When the controller delivers config to a steward (`GetConfiguration`), the effective `desired_version` comes from the tenant-path inheritance resolver only. Issue #3316 removed the config-delivery-time override that had read a steward's `deployment_ring` DNA attribute and applied the matching ring's `desired_version` on top of the resolver's result — that attribute has no write path, so the override always took the no-op fallback branch. This did not remove DNA-attribute-based ring reads elsewhere: the rollout health gate (`queryRingHealthCounts`, `failedStewardIDs` in `features/controller/api/handlers_rollout.go`) and the workflow engine's ring-health node (`features/workflow/nodes/ring_health_node.go`) still query the fleet by `deployment_ring` DNA attribute; see [Rollout Workflow](#rollout-workflow) below.

### Fallback Behavior

`fallback_ring` names the ring used when a steward's `deployment_ring` is absent or names a ring not in the declared set. Prior to Issue #3316, config delivery resolved this per steward on every `GetConfiguration` call and logged a structured WARN when the fallback was taken; that resolution path has been removed; no code now computes or logs an individual steward's fallback outcome. `fallback_ring` remains a declared config field (defaulted by `DefaultFallbackRing` in `features/controller/config/config.go`), but since no steward has a `deployment_ring` DNA attribute set (no write path exists), rollout health queries for any ring currently match zero stewards.

### Ring-Set Change Audit

Every change to the ring set (add/remove/reorder/version change) is logged at INFO level via the structured audit logger with actor, before-state, and after-state:

```
ring_set_changed  actor=controller  before=[pre-release=v0.5.20,...] fallback=default  after=[...]
```

Ring-set mutation happens only via controller config file reload or restart. No live-mutation REST API exists in this version.

### Ordered Promotion Model

The ring order in `deployment_rings.rings` defines the promotion sequence: the operator advances a version from earlier rings (pre-release → early → default → stable) by setting `desired_version` on each ring. The rollout workflow that automates this advancement is described in the [Rollout Workflow](#rollout-workflow) section below.

### Rollout Workflow

`POST /api/v1/rollout` starts a ring-advance rollout that moves a target steward binary version through the ordered ring set. Each ring transition is governed by a configurable soak period and a health gate; if the health gate fails the rollout halts and the operator must resolve the issue before restarting.

#### Ring-Advance Loop

The rollout goroutine processes rings in declaration order:

1. **Set desired_version** — the ring's `desired_version` is updated in-memory to the target version, making it visible to ring health queries for this controller process.
2. **Soak** — if `ring.soak` is non-zero, the goroutine waits the soak duration before sampling health. Zero soak skips the wait.
3. **Query ring health** — the fleet is queried for all stewards with `deployment_ring = <ring>`. Each steward is classified as:
   - **on-version**: `RunningVersion == desired_version`
   - **failed**: has a terminal-failure upgrade record (`status: failed` or `rolled_back`) for this version
   - **pending**: all others (no record yet, or an in-progress upgrade)
4. **Halt or advance**: if `failed / (on_version + failed) > halt_threshold` the rollout transitions to `halted`. Otherwise the ring is marked completed and the loop advances to the next ring.

#### Failure Policy

**Per-endpoint requeue**: a steward that does not reach the target version is not dropped. Its ID is appended to `RolloutRecord.DeferredStewards` after the health gate runs. The steward's `deployment_ring` attribute is never mutated by the rollout; it remains in its ring and will be retried on the next rollout pass.

**Per-ring halt**: if `failed_count / (on_version_count + failed_count) > halt_threshold` (per-ring `RingSpec` field, default 0.05) the rollout halts: no further ring promotions occur, no new dispatches are issued, and a structured error is logged. The operator resolves the failures and re-issues the rollout.

Pending stewards are excluded from the halt-threshold denominator — they are still in-flight and are counted separately.

#### Operator Halt

`POST /api/v1/rollout/{rollout_id}/halt` signals the rollout goroutine to stop advancing. The goroutine checks the halt signal at soak time and at each ring boundary. The rollout record transitions to `halted` status immediately on the API call; the goroutine exits at the next checkpoint.

#### Rollout Status

`GET /api/v1/rollout/{rollout_id}` returns:

| Field | Description |
|-------|-------------|
| `current_ring` | Ring currently being processed; empty when completed |
| `status` | `in-progress`, `halted`, or `completed` |
| `on_version_pct` | Percentage of current-ring stewards on the target version |
| `failed_count` | Stewards with terminal upgrade failures in the current ring |
| `pending_count` | Stewards still in progress in the current ring |
| `rings_completed` | Number of rings that passed the health gate |
| `rings_total` | Total rings in the rollout plan |

Health metrics are computed live against the current ring for in-progress rollouts; terminal states report the final observed values.

#### Rollout restart behavior

The ring-advance goroutine runs in memory on the node that accepted the request.
A controller restart stops that orchestration, and nothing resumes it
automatically: the operator must re-issue the rollout. The current-ring
`desired_version` update changes this process's configuration in memory, not a
Git-backed configuration store.

`RolloutStore` records the rollout durably. In cluster mode the shared database
provider implements it (`cfgms_rollout_records`), so the record, its ring
progress, halt metadata and deferred-steward list survive a restart and are
visible from every node. Each record carries `OwnerNodeID`, the ID of the node
advancing it. On startup a node halts the in-progress rollouts it owned itself,
with the recorded reason `advancing node stopped` and a halt time; the sweep
never touches a rollout owned by a peer node and makes no authority decision.
The node ID is stable across restarts when it comes from `CFGMS_NODE_ID`, which
the non-single HA modes require; a single-server controller that generates a
random ID per start does not match its earlier records, so the sweep leaves
them alone. A rollout whose owning node never returns is not halted by any
other node: that needs a liveness decision under
[ADR-029](decisions/029-controller-leadership-authority.md) or the node
registry and is not implemented.

Providers without a shared rollout store (the single-node SQLite and flat-file
providers) leave the store unwired, and `POST /api/v1/rollout`,
`GET /api/v1/rollout/{id}` and `POST /api/v1/rollout/{id}/halt` answer 503
`ROLLOUT_STORE_UNAVAILABLE`.

After a restart, inspect a halted rollout's reported progress and endpoint
versions, then re-issue `POST /api/v1/rollout`; health/soak checks run again. Do
not infer automatic resume from a persisted rollout record or promise that only
a soak interval is lost. The current implementation is
`features/controller/api/handlers_rollout.go` (`runRollout`, `setRingDesiredVersion`,
`HaltOrphanedRollouts`) with startup wiring in
`features/controller/server/rollout_wiring.go`.
[ADR-008](decisions/008-durable-execution-substrate.md) records the durable
execution direction; it does not establish implemented crash recovery for this
goroutine.

### Config Signing

Every cfg distributed to a steward is signed using the controller's dedicated signing certificate (or server cert in unified mode). The steward verifies this signature before applying, ensuring cfgs cannot be tampered with in transit or injected by a rogue source.

**Cluster signing identity (epic #4687).** In cluster mode every node signs cfgs and commands with one shared signing certificate. Its certificate and key are held in the cluster-atomic secret store, one entry per serial, and are never written to a node's certificate directory; the signing cursor in the shared database names the current serial (and the rotating serial during an overlap window), and a node re-reads it at most every five seconds. A node is in one of three modes — `Unprovisioned`, `LegacyLocal` (it signs with its own pre-existing local key because the cursor names no serial that resolves in the shared namespace) or `Shared`. A rotation through any node takes a cluster-wide claim, stores one new certificate and makes one cursor transition. A cluster that predates the shared identity migrates in three steps, all idempotent and safe on every node at once: each node imports its local signing certificates into the migration namespace, the shared certificate is the serial the cursor names or the one an administrator elects (never the newest), and each node promotes it and deletes its own signing keys once they read back equal. The procedure, the window in which a steward that has not yet confirmed rejects the cluster's signatures, and rollback limits are in [Cluster Signing Identity Migration](../operations/cluster-signing-migration.md). The behaviour across nodes is proven by the three-node scenarios in `features/steward/client/signing_identity_cluster_test.go` and by the fleet suite's `TestFleetRotation`; the design record is the cluster signing identity amendment in [ADR-031](decisions/031-controller-cluster-service-model.md).

**Signing key custody (Issue #4692).** In every mode the signing certificate and key live in the controller's configured `pkg/secrets` secret store, under the `config-signing/` layout; no signing key is written to the node-local certificate directory, at bootstrap or at rotation. The backend is whatever the controller's secret store is: SOPS over the controller storage provider on a single node, OpenBao in cluster mode. A single node builds its key store with `cert.NewSingleNodeSigningKeyStore`, which does not require a cluster-atomic compare-and-swap; cluster wiring refuses such a store. Signing fails closed: if the secret store cannot be read, signing returns an error and never falls back to a local key file. A single node that already holds a local signing key keeps signing with it and reports `legacy_local` until that key is adopted into the store, which happens on the first start after upgrade (see Normal Startup).

**Moving stewards to the shared signing certificate (Issue #4797).** In a migrating cluster each node runs a steward migration service while it is in `Shared` signing-identity mode. For every steward connected to that node without a recorded confirmation for the shared serial, it sends `push_signing_cert` commands one at a time, each waiting for the steward's completion event: first signed by the shared key; failing that, signed by each legacy migration signer in turn until one completes; then a confirmation push signed by the shared key, whose completion is recorded in the cluster-visible acknowledgement store; and only then a push signed by the shared key with `retire_serials` naming every legacy migration serial. The sequence is completion-gated because a steward verifies a command on receipt, before the previous push has necessarily been applied, and it silently drops a command signed by a key it does not trust, so each candidate is bounded by a timeout. The work runs off the connect path in a bounded per-node worker pool, failed stewards are retried at most every five minutes, and a reconciler re-checks the node's connected stewards every 30 seconds. `GET /api/v1/certificates/signing/migration` reports the shared serial, steward and confirmed counts and a bounded list of unconfirmed stewards.

**Retiring superseded signing certificates (Issue #4795).** A rotation leaves the previous signing certificate trusted by stewards until it is explicitly retired. A retirement service on the controller does that at overlap end: on the node holding `HasLeadership()`, when the cursor names a rotating serial whose overlap window has elapsed and `RetiredAt` is unset, it sends every steward a `push_signing_cert` with `retire_serials` naming that serial and then marks the cursor retired with a conditional write (skipped in `LegacyLocal` signing-identity mode). An operator holding an admin certificate can withdraw a named superseded serial immediately with `POST /api/v1/certificates/signing/revoke`; the serial is recorded in the revocation store with a signing-certificate reason and fanned out the same way. A steward that was offline receives the retirement inside the single `push_signing_cert` it gets on connect (`EnsureStewardCurrent`), never as a second command, because a second command signed by the new key could be rejected before the first has been applied. The controller never signs with a revoked serial except in that one delivery, for a steward that trusts nothing else.

## Fleet Management

The controller maintains awareness of all registered stewards and their state.

### Fleet Registry Durability (Issue #663)

The fleet registry is backed by a `StewardStore` (see `pkg/storage/interfaces/business/steward_store.go`). Registrations, heartbeats, and status transitions are persisted to durable storage so the fleet view survives controller restarts without waiting for all stewards to re-register.

**Steward lifecycle states**: `registered` → `active` → `lost` / `deregistered`. A steward that raises a tamper alarm, or is admitted locked, is `tampered` until an operator restores, repairs or bans it (`revoked`); see [Tampered State](#tampered-state-epic-5621). Records are retained indefinitely for audit; a `lost` steward can re-register and will have its record updated in place, and one that connects or heartbeats again is `active`. An admitted connect does not change a status set by an operator, or `tampered`; nor does a heartbeat, except for the two cases under [Fleet Status](#fleet-status).

A decommission (`DELETE /api/v1/stewards/{id}`) makes the record `deregistered`, which is final for that record: the re-admission path (registration refresh) refuses a `deregistered` steward as it refuses a `revoked` one, whatever the tenant's refresh policy says, reads the record again directly before it signs a certificate and before it delivers one, and never changes the status. The claim of a registration entry that names such a steward, and `POST /api/v1/certificates/provision`, refuse it too. The decommission also sets the `pending` and `approved` refresh requests of the device to `expired`; when that write fails it is logged, and the decommission still succeeds. The decommission also ends the steward's connections: the node that serves it closes the control channel it holds at once, every other node closes its own within one re-check, and each data call is admitted as the control channel is, on every node, so new calls are refused and open ones end at the next re-check (see [Control-Plane Admission](#control-plane-admission-issue-4930)). The device can register again with a token that it has not used before, or with a new device key, and is then a new steward.

<a id="fleet-status"></a>**Fleet Status**: a node holds a registry entry for each steward it has served or loaded at startup, and the durable record is shared by all nodes. The two can differ, because `lost` is written to the record only (see [who writes `lost`](#who-writes-lost)), and because the node that changes a status writes the record and its own entry, not the entries of the other nodes. `service.FleetStatus` decides the one status that is shown, and every list, detail, count and selector reads it: `ListFleetStewards` (and with it the fleet query behind selectors, `GET /api/v1/fleet/health`, rollouts and config push), the steward list, the steward detail and the `connection_status` of a steward's compliance. The operator credential manifest that a passkey-signed command needs, and the HTTPS routes that a steward calls with its certificate (its revocation manifest and the authenticated binary downloads), decide on the same status: they refuse a steward that is `archived`, `dormant`, `revoked` or `deregistered`, whichever node serves the request. The HTTPS routes also refuse, with `403`, a steward whose durable record cannot be read, whatever the node's entry holds. (No operator credential manifest is built for a steward that has no entry on the node.) A steward with no entry on the node has the record's status. For one with an entry:

- A record that contact does not end (`tampered`, `revoked`, `archived`, `dormant`, `deregistered`, or another status an operator set) decides.
- An entry that holds such a status (or `quarantined`) while the record is `registered`, `active` or `lost` shows the record's status. Usually another node ended it, for example by a re-admission, a tamper restore or the claim of an approved registration. Each of these writes the record first, so the record is not older than the entry. The next connect to this node makes the entry, and a `registered` or `lost` record, `active`. An admitted connect never ends such a status while the record itself holds it, and neither does a heartbeat, with two exceptions: the heartbeat that completes a tamper repair makes a `tampered` record `active`, and one that reports a tamper code makes an `archived` record `tampered`. An entry with no record, or whose record cannot be read, keeps its status: a registration held as `quarantined` has no record until it is claimed.
- An entry that is `lost` shows the record's status: a peer node may have served the reconnect.
- An entry that is `registered` with a record that is `active` shows `active`. Usually the steward registered on this node and connected to a peer node.
- An entry that is `registered` or `active` with a record that is `lost` is decided by two times. The *time of loss* is the record's `last_seen`, which a transition to `lost` sets. The *last contact* is when this node last received a registration, connect or heartbeat from the steward (`StewardInfo.LastContact`, this node's clock, never the send time in the heartbeat). With no contact since the time of loss, the steward is `lost`. With a later contact, the `lost` is out of date, for example because another node wrote it late, and the steward keeps the entry's status for as long as that contact is no older than the 60-second offline threshold. After that it is `lost`: the contact may not have reached the record, and a record that is already `lost` is not written again when the steward then goes silent. A record without a time of loss does not change the status.
- An entry that is `active` with a record that is `registered` shows `registered` when the record's status was set after this node's last contact with the steward, or when that contact is older than the 60-second offline threshold. Usually another node re-admitted the steward and it has not connected since. The time a status was set is the record's `last_seen`, when it is later than `last_heartbeat_at`. A contact here after that time keeps the entry's status for those 60 seconds.
- Any other entry keeps its own status.

An authenticated connect to any node makes a `registered` or `lost` record `active`, whatever the status of the entry on that node. (A node that has no entry for the steward and finds no tenant mapping for it changes nothing.)

**When the store fails**: the rules above are for a node that can read and write the durable stores. A node that cannot read the record decides on its own entry. With no entry, it refuses the steward on the certificate routes, and its fleet list, if it can still list the steward, shows the status stored with the steward's DNA. A connect with a failed read or write can leave the entry as it was, and the record `registered` or `lost`. The record then becomes `active` with a later contact whose own reads and writes succeed: a connect; for a `lost` record, also the next heartbeat that is written to it; for a `registered` record, also the first heartbeat that a node's heartbeat monitor receives from the steward, or the first after that monitor reported it silent, but no other heartbeat.

**Heartbeat time**: the last heartbeat or authenticated connect that is shown with the status (`last_seen`, the `healthy` and `degraded` counts, cluster owner liveness) is the one this node received, until the steward has been silent here for 60 seconds and the durable record holds a later heartbeat that this node did not write. Then it is the record's `last_heartbeat_at` (`StewardInfo.UseRecordedHeartbeat`), as it is for a steward with no entry on this node, and for one loaded at startup until it connects or heartbeats here. The two times are compared across controller clocks. The record's `last_seen` is not used, because a change of status sets it.

<a id="fleet-dna"></a>**DNA**: the DNA that a steward syncs goes to the shared store and to the registry entry of the node that took the sync. The entry on another node keeps the DNA that this node loaded or took last. `ListFleetStewards`, and with it the fleet query behind target selectors, therefore uses the entry's DNA only for a steward that is connected to this node. For every other steward it gives the DNA stored last; the entry's DNA stays when none is stored, or when the latest record holds no fact. The node keeps in memory the DNA that a list read this way. The next list asks the store for the version, time and content hash of the latest record of each such steward, 1000 stewards in one query, and reads the DNA only of the stewards whose record is another one (each kept DNA is also read again after 24 hours). When the stored DNA cannot be read, the steward stays in the list without DNA and is marked unread (`StewardInfo.DNAUnread`). A selector that only the DNA can decide does not select such a steward, and `FleetQuery.Resolve` returns it apart from the matches. The REST routes listed in [Stewards a selector could not decide](../api/rest-api.md#undecided-stewards) report it in the `X-Stewards-Undecided` response header, `cfg` prints a warning, the web UI shows a notice, and a workflow script step lists it as `undecided_devices` in its output. These actions do not take a fact of an unread steward as absent: a script parameter with a DNA source refuses the step (`script.ResolveDeviceParams`), a rolling batch job gives the steward a batch of its own, and a ring health count includes a steward with an unknown ring whose upgrade to the version failed. The cluster views show an unread steward in no cluster. Right after a steward connects, its entry can still hold older DNA, until a heartbeat with another DNA root requests a full sync. The cluster membership in config resolution reads the DNA of the one steward by the same rule and lists no fleet. The list also marks a steward whose controller tags cannot be read (`StewardInfo.TagsUnread`, see [Controller-Side Tag Store](#controller-side-tag-store-issue-2542)).

**Tenant**: a move to another tenant writes the shared durable stores and the registry entry of the node that handled the request only. `ListFleetStewards`, and with it the fleet query behind target selectors, therefore takes the tenant from the steward record (from the device-tenant mapping when there is no record), not from the entry. The reads of one steward (`GetStewardInfo`, `TenantForDevice`) do the same on every call, for a steward that has an entry on the node, so the per-steward routes, the steward-facing transport handlers and the resolution of the steward's configuration and roles use the new tenant on every node as soon as the move is recorded. A DNA sync stores the DNA record under it. When the tenant of one steward cannot be read, these reads log it and return the tenant of the entry, which the steward may have left; configuration resolution, and the check of the directory domains the steward declares, return an error instead (the routes that read or write the configuration or the reboot window of a steward, the launcher rollout writes that name a steward and the rollback routes answer `500`, `TenantForDeviceChecked`), and a steward whose sync failed this way keeps the configuration it has. A resolution reads the tenant when it starts and again when it selects the roles, and also returns an error when a move was recorded between the two reads, so one configuration never mixes two tenants. A move recorded after the second read is not detected: that resolution still gives the former tenant's configuration and roles, and the next one gives the new tenant's. When the records cannot be read, the list falls back to the tenant in the mapping or the entry. A decision that must not rest on it reads `ListFleetStewardsWithRecordedTenant`, which fails instead: a config push is then refused with `500`, and an interrupted push that needs a crossing decision is not sent and stays in progress until a controller next resumes it at startup.

<a id="who-writes-lost"></a>**Who writes `lost`, and when**: the durable record decides, on every node by one rule (`heartbeat.RecordSilent`). A record may become `lost` when it is `active` or `registered` and its last heartbeat (`last_heartbeat_at`, or `last_seen` when it has none) is more than 60 seconds old on the writing node's clock. Any other status stays as it is. Two writers apply the rule:

- **The stale callback.** The heartbeat monitor of a node reports a steward that the node has served and has not heard from for 60 seconds. The callback then reads the record. A record with a newer heartbeat means that a peer node serves the steward, and nothing is written. When the record cannot be read, nothing is written either.
- **The lost sweep** (`heartbeat.LostSweep`). Every 30 seconds it judges all `active` records, so it also marks a steward that was silent before the controller started or whose serving node stopped, and one the callback could not decide. In a cluster only the node with lease-backed authority (`HasLeadership()`) sweeps, and no node does in blue-green mode, which has no such authority; a single node always sweeps. A node does not sweep in the first 6 minutes after it starts: the 5-minute cap of the steward's reconnect backoff plus the 60-second threshold. A restart of a single node, or of all nodes of a cluster, therefore does not show the fleet as lost while the stewards reconnect. When one node of a cluster stops or restarts, the other nodes keep judging: a steward of that node is `lost` once it has been silent for 60 seconds, until it connects again.

**When a connected steward shows `lost`**: an authenticated connect is written to the record as a heartbeat (`EnsureSteward`; for a `tampered` steward only while the record holds no heartbeat), so a steward that moves to another node within 60 seconds stays `active`, and one that was away for longer is `active` from the moment it connects. The record of a connected steward becomes `lost` only in these cases, and its next heartbeat write makes it `active` again:

- A heartbeat or a connect reaches the record between a writer's read of the record and its write of `lost`. The two are separate store calls.
- The record itself passes 60 seconds. A node writes a heartbeat to the record only when its last write for that steward is at least 30 seconds old, so a missed heartbeat or a failed write can leave a connected steward's record that old.
- The clock of the node that wrote the heartbeat is behind the clock of the node that applies the rule. Keep controller clocks synchronized.

**Enrollment at claim, not at check-in (Issue #3403)**: A steward's durable `StewardRecord` is written at cert-issuance time (the "claim" step), not lazily at the first gRPC check-in. Both registration paths write the record at the same point:
- **Direct approval** (`handleRegister` with `AlwaysApproveHook`): `handleRegister` itself calls `StewardStore.RegisterSteward` with `StewardStatusRegistered` inline, before returning the cert bundle (pre-existing write, Issue #2095, unchanged by this story).
- **Quarantine → approve → claim** (manual-review flow): the steward polls `/api/v1/registration/status/{id}` once the operator has approved the pending entry; `buildClaimResponse` calls `StewardStore.RegisterSteward` at that poll, before the cert is returned.

Both paths enforce the same tenant-scoped `device_id` uniqueness rule before writing. `handleRegister` rejects a registration whose `device_id` is already held by another steward in the tenant (HTTP 409), and `buildClaimResponse` re-runs that check immediately before its own write: the register-time check cannot catch a collision between two enrollments that are both still pending, because neither has a `StewardRecord` yet. A colliding claim is refused with 409 and mints no certificate. Cross-tenant collisions remain allowed — each tenant namespace is independent. The rule keeps `GetStewardByDeviceID` unambiguous; it is the single lookup behind the registration-refresh revocation gate, so a second record sharing a `device_id` would let a revoked steward pass that gate against its sibling's identity key.

**Device key algorithms and proof of possession (ADR-011 Amendment 3, Issue #4973)**: the controller accepts two device key algorithms, `ed25519` (the default when `key_algorithm` is absent) and `ecdsa-p256`, and stores the algorithm on the `StewardRecord` and the pending registration entry (`key_algorithm`; an absent value reads as `ed25519`, so existing records need no migration). At registration `handleRegister` validates `identity_key_pub` by algorithm: `ed25519` is the base64 raw 32-byte key; `ecdsa-p256` is the base64 PKIX (SubjectPublicKeyInfo) DER encoding of a P-256 key, and `device_id` must equal the lowercase hex SHA-256 of that DER. Any other algorithm string, a wrong key type or curve, or a mismatched `device_id` is a 400 and nothing is stored. The refresh handshake (`/refresh/complete` and `/refresh/claim`) verifies the proof of possession by the **stored** algorithm through the injectable `PoPVerifier.Verify(alg, pub, digest, sig)`: the digest is the unchanged `sha256(nonce || device_id || server_ts)`; Ed25519 signs it as a message, and ECDSA P-256 signs the 32-byte digest directly (no second hash) as an ASN.1 DER signature.

**Algorithm changes are refused (downgrade guard)**: a request that names a different algorithm than the one stored for its `DeviceID` is refused before any signature verification, with an audit event (`refresh_rejected`, reason `key_algorithm_mismatch`; `registration_rejected`, reason `key_algorithm_change`, at registration). On `/refresh/complete` and `/refresh/claim` the check runs after the nonce is consumed and answers 401, identical to an invalid signature; revocation and tenant checks still come first, so a revoked device never reaches the verifier. On registration re-presentation of an existing `DeviceID` the answer is the same 409 as any other existing-device collision. The only path that changes a record's algorithm is the operator move-identity endpoint, which carries the pending entry's algorithm through `RebindStewardIdentity`.

In both cases, `status = registered` at enrollment and `status = active` after the first gRPC check-in. A steward that is enrolled (cert issued) but has never connected is present in `StewardStore` and therefore visible in the fleet registry after a controller restart via `LoadFromStorage` — it cannot silently disappear due to a backend migration or node replacement that clears in-memory state.

An **unapproved** steward (pending entry in `PendingRegistrationStore`, operator has not yet acted) has no `StewardRecord` and is invisible to `LoadFromStorage`. It cannot receive config pushes or participate in convergence until its cert is claimed.

**Implementation**: `features/controller/fleet/fleet.HealthTracker` wraps a `StewardStore` for durable fields and keeps ephemeral per-process metrics (`HealthMetrics`: task latency counters, config error counts) in-memory only. The in-memory metrics are not persisted and reset on restart — this is by design.

**After a restart**: `LoadFromStorage` warms the in-memory registry from two sources: DNA storage (connected stewards that have sent at least one check-in) and `StewardStore` (all enrolled stewards including those that have never connected). This union guarantees that a steward enrolled on one controller node is immediately visible after a failover or backend migration, without waiting for it to reconnect.

### Durable Device-Tenant Mapping (Issue #3324)

Tenant resolution for a steward is backed by a dedicated `device_tenant` table (SQLite migration v2 / PostgreSQL schema), not by DNA. This is deliberate: the flat `DNARecord`/`dna_history` store is steward-writable data (`SyncDNA` replaces a steward's DNA wholesale on every refresh cycle), and deriving tenant from it would let a compromised steward influence its own tenant scoping — the invariant Issue #2008 forbids. `device_tenant` is written only by the controller at registration time (`RegisterSteward`, `AcceptRegistration`) and on an authenticated admin move (`UpdateStewardTenant`); the connect-hook reconnect path always passes an empty tenant so the durable value wins.

`lookupDurableTenant` (`features/controller/service/controller_service.go`) reads exclusively from `device_tenant` via `GetDeviceTenant` — `ok=false` means "tenant unknown," and callers must decline to fabricate a tenant-scoped registry entry rather than fall back to DNA.

**Controller-startup registry recovery** (`LoadFromStorage`) warms the in-memory steward registry from two sources:

1. **DNA storage**: tenant from `ListDeviceTenants()` (primary); `GetLatestByDeviceID`'s `record.DNA` for the DNA payload only, never for tenant. The single fallback to `record.TenantID` covers the narrow window between a `dna_history` write and a controller restart where the corresponding `device_tenant` write did not complete — migration v2 backfills `device_tenant` from `dna_history` on upgrade, so this fallback is a transient gap, not a steady-state path.

2. **StewardStore** (Issue #3403): `ListStewards()` is called after the DNA enumeration. Any steward present in `StewardStore` but absent from DNA storage (enrolled but never connected) is added to the in-memory registry using the tenant and status from its `StewardRecord`. This source is the fix for a validation lab incident where 3 HV-host stewards enrolled on 2026-08-01, never reconnected, and became invisible after the 2026-08-05 Postgres cutover that wiped DNA storage.

A device with no resolvable tenant from either source is skipped rather than warm-loaded with a fabricated tenant, per the Issue #2008 no-fabrication contract.

### DNA History Retention

The fleet DNA store (`features/controller/fleet/storage`) keeps the DNA records of each device in the table `dna_history`. SQLite and PostgreSQL follow the same rule.

- **Current record.** The row of a device with the highest version, and the row with the newest stored time. Usually they are one row. They differ when the versions do not follow the stored times: in data written before versions followed the order of the stores, or when the clocks of two nodes differ. Neither is ever removed, however old it is.
- **Historical records.** Every other row of the device. One is removed when it was stored more than 90 days ago, or when the device has more than 1000 of them; the oldest go first. The limits are the values of `storage.DefaultConfig`; the controller has no setting for them.
- **References.** With deduplication, which the controller does not turn on, the rows in `dna_references` follow the same rule, and the historical records of both tables count together. A `dna_history` row stays while a `dna_references` row has its content hash.

**The sweep.** The DNA storage maintenance cycle runs every 5 minutes and removes what is over the limits, at most 100 rows in one transaction. In a cluster only the node that holds the lease `controller-dna-storage-maintenance` sweeps, and it starts no further transaction when it loses the lease. There is no progress record: each sweep selects again what is over the limits, so the next one goes on after a stop. A row that gets a new record between the selection and the removal stays. A fault on one device is logged, the other devices are swept, and the next cycle tries again. On SQLite, which has one node, the controller also removes the old records of a device after it stores a new one. On PostgreSQL a store removes nothing.

When the controller stops, it cancels a running cycle and waits for it before it closes the database.

**Disk space.** PostgreSQL uses the space of removed rows again for new rows, but does not give it back to the operating system.

`cfgms_dna_history_removed_records_total` and `cfgms_dna_history_sweep_failures_total` count the removed records and the failed sweeps (see [Service-Level Signals and Markers](../operations/service-level-signals.md)).

### Controller-Side Tag Store (Issue #2542)

The tag store (`features/controller/tagstore`) provides a durable store of operator-assigned tags keyed by steward ID.

**Why a separate store — not DNA attributes:**
The controller replaces a steward's DNA wholesale on every DNA update that it accepts from the steward, after a convergence run that found a change for example (`SyncDNA` in `controller_service.go`). Any tag written into the DNA record would be clobbered by the next update. The tag store is the clobber-proof source of truth for controller-owned metadata. (`DNA.Attributes` — the legacy flat map that was the prior candidate for in-band tag storage — was retired in Issue #3331; DNA now carries only `DNA.Fragments`.)

**Invariant:** Admin sets tags here; a DNA update never touches this store. Tags survive controller restarts and DNA updates.

**Tag format:** `^[a-z0-9][a-z0-9-]{0,63}$` — lowercase alphanumeric start, hyphen-and-alphanumeric body, 1–64 characters. Enforced at write time. Keeps tags selector-safe without escaping.

**Where the tags are kept:** `initializeTagStore` (`features/controller/server/server.go`) chooses the storage of `tagstore.Store`. The controller service and the REST server use the same store.

- **Single node:** the table `steward_tags` of the SQLite file at `storage.sqlite_path`. When the file is not configured or cannot be opened, the controller starts without a tag store and the tag routes answer `503 TAG_STORE_UNAVAILABLE`.
- **Cluster:** the table `cfgms_steward_tags` of the shared PostgreSQL database (`business.StewardTagStore`, Issue #7477). A tag that is set or removed through one node is set or removed on every node, so each node selects the same role configs by tag. A change of tags locks the steward's row, so changes of one steward through several nodes do not overwrite each other.

**Carry-over into the cluster store:** when a cluster node starts and the file at `storage.sqlite_path` exists, it adds the tags in that file to the shared store before it serves (`CarryOverFrom`).

- **Merge rule:** the stored list is the union of the shared list and the list of the node. No tag is lost. The file has no mark of a removed tag, so a tag that was removed on another node can come back. When the steward already has a shared entry and the two lists differ, the node logs, when it carries the row over, the warning `Steward tags of this node differ from the shared ones` with the steward ID, both lists and the stored list. For every other row that it carries over it logs the same fields at info level. An administrator removes a tag that is not wanted.
- **Once:** `cfgms_steward_tag_carryovers` records each carried row by a hash of the steward ID, the tags and the time of the change, in the transaction that stores the union. The next start does not carry the same row again. A row that changed since is carried again.
- **Time of the change:** a steward without a shared entry gets the time of its row in the file, or the current time when that time cannot be read. A list that the union does not change keeps its time.
- **The rows of the file are not changed,** so that a rollback to a build that reads it finds its tags.
- **Failure:** the controller does not start when a row cannot be read or stored. The error names the file and, for a single row, the steward.
- **Tenant of the steward:** the tag routes of a cluster node answer `500 INTERNAL_ERROR` to a caller allowed in the tenant of the node's registry entry when the recorded tenant of the steward cannot be read: the entry can name a tenant that the steward has left, and a change would apply on every node. A single node then uses the tenant of its entry.

**API:**
- `Set(ctx, stewardID, []string) error` — replace the full tag list (validates format, rejects duplicates)
- `Get(ctx, stewardID) ([]string, error)` — returns empty slice when no tags exist (not an error)
- `Delete(ctx, stewardID) error` — remove the entry (idempotent)
- `Update(ctx, stewardID, fn) ([]string, error)` — change the list in one transaction
- `TaggedFor(ctx, []string) (map[string]Tagged, error)` — the entries of many stewards in one query, each with the time of its last write; an entry that cannot be decoded is marked `Unreadable`

**Tags that cannot be read:** `ListFleetStewards` marks a steward `TagsUnread` when its entry holds tags that cannot be decoded, and every steward when the store cannot be read. An entry of the SQLite store of which only the time cannot be decoded has known tags. A `tag:` term matches a marked steward only by a tag of its DNA, and a `dna.tags:` term, which is compared with the whole list, never matches it. A marked steward that does not match, but matches every other term, is returned by `FleetQuery.Resolve` as undecided. The REST routes, `cfg`, the web UI and a workflow script step report it (see [Stewards a selector could not decide](../api/rest-api.md#undecided-stewards)), and the answer to a question of a run has a note with the number of these stewards whose DNA could be read; the others are in the note for unread DNA. A script parameter without a run value refuses the step when its value for a marked steward depends on the DNA path `tags` (`script.ResolveDeviceParams`). A controller without a tag store marks no steward.

### Session Token Store (Issue #2774)

The session token store (`pkg/session` + `pkg/storage/providers/sqlite`) provides a durable backing store for `pkg/session.Manager`. At bootstrap the controller calls `initializeSessionStore` (`features/controller/server/server.go`) which selects the backing store based on `storage.sqlite_path`:

- **SQLite configured** — on the OSS composite (single-node SQLite) path the session token store is built on the business stores' shared handle at `cfg.Storage.SQLitePath`, so the file's schema is initialized once, and the storage manager owns and closes that handle (the server does not close it). The batch job and upgrade stores are on the same shared handle. Without a business-store bundle, `SQLiteSessionTokenStore` is opened on a dedicated handle at the same path and the server closes it. The cluster and database storage managers do not supply a shared session-token store, so there the cluster Postgres store applies (cluster mode with a DSN) or the dedicated-handle path above. Both the CLI session manager (ADR-014 defaults: idle 15m / absolute 8h / grace 30s) and the web session manager (idle 60m / absolute 12h / grace 30s) share this store. Sessions survive controller restarts and, with the multi-node store backend (separate story), cluster failovers.
- **SQLite absent** — `session.NewMemStore()` is used. Sessions are operational but are lost when the controller process stops.

Either way, `httpServer.SetDurableSessionStore(sessionStore)` is called on every startup path so `sessionManager` and `webSessionManager` are never nil, and `POST /api/v1/sessions` / `POST /api/v1/web/passkey/login/begin` / `POST /api/v1/web/passkey/login/finish` never return 503 SESSION_UNAVAILABLE.

The security invariant is unchanged by the backing store: `session.Manager` always passes `session.HashToken(token)` to `Store.Set`/`Get` — the raw token value is never stored or logged.

Per session the store also records the device key's RFC 7638 SHA-256 thumbprint and its algorithm (`key_thumbprint` and `key_algorithm` in `session_token_records` (SQLite) and `session_token_store` (PostgreSQL)). Both are set once at issuance, and a store update never changes them (`pkg/session/contract.go`). The store keeps the one-time proof IDs in `session_proof_ids` for the proof's lifetime. All nodes that share the store share the IDs, so a proof is accepted once across the cluster. The store purges expired IDs. Both durable stores also remove session rows whose absolute expiry has passed: after a successful `Set` or `Rotate`, at most once every 30 seconds per store instance, one purge removes up to 1,000 such rows, and a larger backlog drains over later purges. All rows of a session share its absolute expiry, so a rotated-away row of a live session stays until the session itself expires. On PostgreSQL the purge reads the expired rows across tenants and deletes them tenant by tenant, one short transaction each, under the `session_token_store` row-level security policies; it never waits for a lock, and leaves a row whose session is being written or revoked at that moment for a later purge. A failed purge is logged and does not change the result of the write that ran it. A token of a removed session is still refused, but no longer as expired: a node that has not cached the session answers as for an unknown token, and a node that has answers as for a revoked session, as with the in-memory store. The CLI session manager is built with `RequireKeyBinding` in `SetDurableSessionStore` (`features/controller/api/server.go`): it issues no CLI session without a key and refuses a stored one that has none.

### Control-Plane Admission (Issue #4930)

`transportServer.ControlChannel` admits a steward only after two independent checks on the mTLS-verified peer certificate, in this order (`transportServer.Register`, whose answer carries no certificate or configuration, makes the first one):

1. **Certificate revocation.** The peer's client-certificate serial is looked up through `cert.Manager.IsRevoked` (injected with `WithRevocationChecker`, always wired by `features/controller/server`). A revoked serial is refused with `codes.PermissionDenied`; a lookup error is refused with `codes.Unavailable` (fail closed) and logged with sanitized values. The steward treats `PermissionDenied` as an identity rejection and follows the re-admission path.
2. **Record status.** The approval checker confirms the steward record is in a reconnect-capable state (`registered`, `active`, `lost`, or `tampered`: a tampered steward stays admitted so it keeps reporting, and what it may receive is gated separately).
   The checker is `IsApproved` (`approval.go` of the gRPC control-plane provider). It reads the durable record, and `StewardStatus.MayConnect` in `pkg/storage/interfaces/business/steward_store.go` is the one list of these states, so every node that shares the steward store gives the same answer.

Revocation therefore takes effect at admission even while the steward record stays `active`. An already-open ControlChannel repeats both checks every 30 seconds (`WithRevocationRecheckInterval`) and is closed with `PermissionDenied` once the serial is revoked or the record has a status that is not admitted, so such a steward is cut off within one re-check interval (30s plus store propagation delay), whichever node holds the channel. The node that serves a decommission or a ban closes the channel it holds at once. A transient lookup error during a re-check keeps the stream open and is retried on the next tick; new admissions still fail closed.

Every other steward stream on the shared gRPC server (BulkTransfer, FetchModuleBundle, LogStream, OsqueryQuery, SyncConfig, SyncDNA, TelemetryStream, Terminal) is covered by a stream interceptor installed in `Server.Start` (Issue #5370). It makes the same two checks at admission, the certificate serial through `cert.Manager.IsRevoked` and the record status through `IsApproved`: a revoked serial or a status that is not admitted is refused with `codes.PermissionDenied`, a lookup error with `codes.Unavailable` (fail closed) unless the other check refuses. A stream without a client certificate is refused too, with gRPC status code 16. While the stream is open the interceptor repeats both checks every 30 seconds and ends the stream once one of them refuses: the client sees `PermissionDenied`, and the handler ends with the stream, also one that waits for the steward to send or to read. A transient lookup error during a re-check keeps the stream open and is retried on the next tick. ControlChannel is skipped by the interceptor because the provider already checks it. No handler of these streams decides itself whether the status is admitted; `CheckStewardPull` decides what an admitted steward may pull.

**Live queries.** The controller keeps the newest `OsqueryQuery` stream of each steward (`features/controller/osquery`). A newer stream of the same steward ends the older one, and queries that wait on the older one end as disconnected. `QuerySteward` sends a checked query to one steward and waits at most 10 seconds for its answer. When the certificate of the steward is revoked, or its record has a status that is not admitted, the interceptor ends the context of its stream, and the handler ends with it. The rows of all answers to one question share 32 MiB, of which one steward gets at most 8 MiB; rows that no longer fit are left out and the answer is partial. One node answers at most 8 live questions at a time and refuses one more with 503 `QUERY_BUSY`. Each stream is held by the one controller node the steward is connected to. In a cluster, a node without the stream finds that node in the steward-routing table and asks it with `RunLiveQuery` of the [internal delivery RPC](#cluster-command-delivery--routing-table--internal-rpc--outbox-adr-031-decision-3-issue-3764). This needs `internal_delivery_listen_addr` on every node. [The osquery module](modules/osquery.md) describes the way of a query.

Unary steward RPCs other than `Register` (whose certificate the provider already checks, and whose answer carries no certificate or configuration) — `Ping` and the secret-bearing `IssueInitialCredential` (Issue #5555) — are covered by a unary interceptor installed alongside the stream interceptor. It applies the same admission check before the handler runs: a revoked serial or a status that is not admitted is refused with `codes.PermissionDenied`, a lookup error with `codes.Unavailable` (fail closed), and a call without a client certificate with gRPC status code 16. Unary calls are short-lived, so there is no re-check.

### Host Provenance at Admission (Issue #4949, ADR-034 §2)

The admission pipeline order is: **revocation, approval, provenance**. Provenance runs only for a connection the first two gates already admitted, and is demote-only (ADR-011 §7): it classifies the connection and can never admit one they refused.

The steward sends its host attributes as gRPC metadata on the `ControlChannel` call (`x-cfgms-host-attrs`, base64 of a JSON string map, hard cap 4 KiB). `transportServer.ControlChannel` reads it and, through the checker injected with `WithProvenanceChecker`, scores it against the steward record's `LastProvenanceJSON` using `registration.ProvenanceMatcher.ScoreAdmission` at `registration.ProvenanceMatchThreshold` (0.60). The decision is one of:

`ScoreAdmission` rules: DNA keys never count; a baseline key that is absent or empty in the incoming report is skipped (neither matched nor divergent); `install_date` is not scored while the baseline holds a stable key (`machine_id`, `disk_serials`); `nic_macs` is scored by **set overlap** — any MAC present in both baseline and report is a match, no shared MAC is divergent; every other key is an exact match.

- `unknown` — no baseline is recorded, no attributes were sent (an old steward without the collector, or an oversized/unparsable header), or the check could not be made. The connection is admitted exactly as before.
- `approved_machine` — score at or above the threshold.
- `copy` — score below the threshold. The controller writes a `security_event` audit entry `steward_provenance_divergence`, severity `high`, carrying the decision, score, matched/total field counts and the **names** of the attributes that differed (never their values), rate-limited to one per steward ID per minute. The stored baseline is not touched. The decision is also passed to the `IdentityConflictObserver` so a duplicate-identity report carries the same evidence. A `copy` decision is refused at the admission gate described under "Refusing a Copied Identity" below.

**Baseline.** `LastProvenanceJSON` is written (trust on first use, audited as `steward_provenance_baseline_recorded`) at the first admission that presents attributes while the baseline is empty, and when a steward collects an operator-approved refresh (`POST .../refresh/claim` carries the steward's current attributes; they replace the baseline and are audited as `steward_provenance_rebaselined`). A legitimate hardware change therefore re-baselines through an operator, never automatically; a connection that scores below threshold never overwrites the baseline. DNA fields are dropped before anything is stored.

**Store failures fail toward the pre-provenance behaviour.** If the steward store cannot be read, the connection is admitted as `unknown` and the error is logged (sanitized) at error level, so a store outage does not lock the fleet out. The revocation and approval gates ahead of it still fail closed.

**Limit (false attributes).** The attributes are self-reported by the endpoint, and a copy controls its own steward binary. A disk-image clone carries `machine_id` and `install_date`, but normally not the NIC and disk hardware, so a clone with different MACs scores low (on macOS/Windows, where `disk_serials` is not collected, the NIC set is the deciding signal). A clone that also carries the original MACs (for example a VM clone with a preserved MAC), or an attacker who has learned the full attribute set, is not caught by provenance; the concurrent-connection check (#4948) is the control for that case. Provenance raises the cost of an unnoticed clone and leaves an audit trail; it is not proof of identity, and certificate revocation remains the authoritative control.

### Duplicate Steward Identity Detection (Issue #4948, ADR-034 §3)

After the revocation and approval gates and before `registry.Register`, `transportServer.ControlChannel` looks up the steward ID in the connection registry. If a live stream exists and its remote host (IP, port stripped) differs from the new peer's host, the provider reports an `IdentityConflict` to the observer injected with `WithIdentityConflictObserver`. A reconnect from the same host (a restarting steward whose stale stream has not yet errored) is not a conflict, and the new stream still replaces the stale one.

Detection itself only reports; the refusal that follows is described in the next section. The controller's observer writes an audit event of type `security_event`, action `steward_identity_conflict_detected`, severity `high`, resource `steward`. Details carry both peer addresses and both client-certificate serials; the tenant is resolved server-side from the fleet record. Events are rate-limited in memory to one per steward ID per minute. Operators see them through `GET /api/v1/audit/entries` and `cfg controller audit list`.

**Limitation:** the connection registry is per controller node. A duplicate that connects to a different node of a cluster is not detected.

### Refusing a Copied Identity (Issue #4950, ADR-034 §2 and §4)

After the revocation and approval gates, and before `registry.Register`, `transportServer.ControlChannel` applies two rules, in this order:

1. **Provenance first.** A `copy` provenance decision is refused. A live connection for the same steward ID from a different peer host is displaced by a newcomer whose provenance is positively `approved_machine`: the newcomer is admitted and the existing stream is closed with the same refusal (`registry.StewardConnection.Evict`). This holds even when the copy connected while the original was offline.
2. **The holder keeps the channel.** Otherwise a newcomer from a different peer host than a live connection is refused, whatever its provenance (`unknown` included), and the first connection is not disturbed.

A same-host reconnect (a restarting steward) is neither a conflict nor a refusal; the new stream replaces the stale one as before.

The refusal is `codes.PermissionDenied` with an `errdetails.ErrorInfo` detail: `Reason: "IDENTITY_IN_USE"`, `Domain: "cfgms.io"`. The message text is fixed and never names the other endpoint's address, hostname or provenance. The refusal is the only admission refusal that carries a reason; revocation (`PermissionDenied`, "client certificate revoked") and the approval gate ("steward reconnect not approved") carry none and are not treated as copies. A steward that receives `IDENTITY_IN_USE` re-keys and registers as a new device with `clone_of` (see the steward operating model); the controller records `clone_of` on the pending registration and shows it in `cfg registration pending`.

### Records of Steward Certificates

The certificate directory (`pkg/cert` `FileStore`) belongs to one node. The controller's secret store, which the nodes of a cluster share, therefore holds one record for each client certificate issued to a steward, beside the records of payload-signing certificates (`features/controller/api/signing_certificate_records.go`). A record names the certificate by common name and serial, and has the client ID and the validity times when they are known. It never holds a key. It is filed under the common name, because that is the steward ID a connection is admitted as. A common name that is longer than 128 characters or that no steward route accepts as an ID gets no record.

A record is written in three places:

- **At issue.** The immediate registration, the claim of an approved registration, the refresh (a repair included) and `POST /api/v1/certificates/provision` write the record before they answer with the certificate. When it cannot be written, the certificate is revoked and the request fails.
- **At start.** A starting node goes through its certificate directory and records each client certificate that carries no payload-signing, admin or root-scope marker, also when it has expired. The certificate that the node presents to its peers is left out. This runs in the background. The start waits up to 10 seconds for the first attempt, and a failed attempt is repeated every 30 seconds. A certificate whose content cannot be read is logged and left out.
- **At connect.** When a connection passes the revocation and approval gates on a certificate with no record, the node writes one. For a connection that is then refused as a copy, the node tries this on the first connection with that certificate only.

**The current certificate.** A steward has one entry that names two serials: the last certificate issued, and the last one a connection was accepted on. The first is written at issue, after the record; a refresh writes it as its last step, so a certificate that is withheld is not named. The second is written on the control channel, after the copy check and the registration of the connection, beside the serving of the stream, and only when it differs from the stored one. The two are different while a new certificate has not reached the steward. A record written at start names no certificate as current: the node cannot tell whether a different node issued a newer one. A node that cannot write at connect logs a warning and does not refuse the steward; the next accepted connection tries again.

**Revocation.** Rotate-credentials, identity move, ban, repair and the link of a locked copy (for the old ID and for the copy's ID) all revoke through `stewardRevocationRun.execute`. It revokes the serials of the entry, of every record of the steward and of the node's own directory, and reads the entry again at the end. When the entry names another certificate than before, a node issued one or accepted a connection on one meanwhile, and the revocation runs again. The entry is read from the store and not from the node's cache. An action answers success only for a steward whose current certificate it knows; the exception is a repeated link that has only its last step left, which revokes nothing. When the entry names two serials, both are revoked. The answer and the audit event separate what this call revoked from what was revoked before, and name the current certificate. A failed read of the entry or of the records fails the action.

- **A record that cannot be read.** The listing of the records (`SecretFilter.IncludeUnreadable`) also names each record that cannot be decrypted or parsed. The serial in its name is revoked with the others. When these revocations succeeded, the record is then replaced by one made from that serial, and the action fails as on any failed revocation. An entry that cannot be decrypted or parsed is replaced by one that names no certificate and has the mark that the next refresh needs an approval; the certificates in the records and in the node's directory are revoked. The next action finds the current certificate as described in the next two points. The replacement is a compare-and-swap that the SOPS store accepts only for a record that it cannot read (`SecretRequest.ReplaceUnreadable`), so in a cluster it never takes the place of what another node has written meanwhile. When the replacement cannot be written, the record stays and the next action meets it again; a rotation whose entry cannot be replaced ends before it revokes anything. The node logs an error in both cases. When the name of such a record holds no serial, the record stays, and a revocation for this steward fails until the record is removed from the store. Each node judges with its own secrets key. A node whose key differs from the key of its peers cannot read what they wrote, and would replace a record that they can read. Such a node normally ends its start with an error, because it cannot decrypt the audit key in the same store. A differing key is still a possible cause: when such a record appears in a cluster, check that `CFGMS_SECRETS_KEY_FILE` holds the same key on every node ([per-node settings](../deployment/controller-cluster/walkthrough.md#key-configuration-per-node-env-vars)).
- **Current certificate not known.** When the entry names no serial, the certificates that are known are revoked and the action ends with `STEWARD_CERTIFICATES_NOT_FOUND`: rotate-credentials gives the record its status back, a move and a link fail as they do on any failed revocation, a repair ends as failed and leaves the steward locked, and a ban stays in force and is reported as an error. A link checks the old ID before its first step, so the copy keeps its record. A steward is in this state when no node has issued it a certificate and it has not connected since the cluster runs this version, when the write at its connection failed, or when its entry was replaced because it could not be read. Its next accepted connection ends it, and so does the next certificate a node issues to it. When the action has revoked the certificate the steward uses, the steward is refused and asks for a new one through its refresh.
- **One controller without a cluster.** It is the only issuer, so when the entry names no serial, the newest certificate in its directory is the current one.
- **A refresh at the same time.** The steward's entry also counts the rotations: once when one starts, before the record is archived, and once when it succeeds. A refresh notes the count before it signs, records its certificate, and names it in the entry as its last step, in one compare-and-swap that requires the same count. When the count is different, or the steward was archived or bound to another device meanwhile, the certificate is revoked and not handed out, and the steward has to ask again. A certificate that an action has revoked before the last step of the refresh is not handed out either. An archived steward whose refresh is withheld after its status changed is archived again.
- **The end of a rotation.** A rotation succeeds with one compare-and-swap of the entry. When the entry names another certificate than it did before the records were listed, the rotation revokes again first. The same write sets the mark that the next refresh needs an approval, and the refresh is then queued whatever the status of the record says. The approval of a refresh, the completion of a repair, and a certificate that a registration or an operator issues take the mark away. A locked steward renews by the refresh policy of its tenant, and the mark stays.
- **Rotations at the same time.** A rotation that fails gives the record its status back only while no other rotation has started or succeeded since. The entry holds the status from before the open rotations, so when all of them fail, the last one gives that status back.
- **A move and the queued machine.** A move revokes after it has bound the record to the queued machine and before it approves the queued entry, so the new certificate of that machine is not among the revoked ones. When the approval fails, the record is bound to the previous machine again, and what was revoked stays revoked. The queued entry names the copy again. The answer says whether the revocation succeeded and which of these steps could not be undone.
- **A caller that goes away.** Once an action has made its first change, it runs to its end, its rollback and audit event included. The audit event of a failed action holds what the action revoked, and `rollback_failed` when an earlier step could not be undone.
- **Start of a node.** Until the step at start is done, the node answers these actions with `503`.
- **Rolling upgrade.** Every certificate is covered, and the mark that a refresh needs an approval holds, once all nodes run this version. A certificate that has no record gets one when the node that has it in its directory starts, or when the steward connects with it.

### Operator Actions on a Detected Clone (Issue #4951, ADR-034 §5)

Three endpoints back the operator verbs; the [identity clone runbook](../runbooks/steward-identity-clone.md) says when to use each.

- `GET /api/v1/stewards/identity-clones` (`steward:read`, tenant-scoped) joins the `steward_identity_conflict_detected` and `steward_provenance_divergence` audit events with the pending registrations whose `CloneOf` names the steward. It reads the audit manager and `PendingRegistrationStore.ListPending`; nothing new is stored.
- `POST /api/v1/stewards/{id}/credentials/rotate` (`steward:rotate-credentials`, AssuranceStrong) revokes the steward's certificates ([Records of Steward Certificates](#records-of-steward-certificates); refused at admission by the #4930 gate, including open streams) and moves the record to `archived`, so the next refresh is queued for approval. Audit: `steward_credentials_rotated`.
- `POST /api/v1/stewards/{id}/identity/move` (`steward:move-identity`, AssuranceStrong) takes `{"pending_id"}` of a pending same-tenant copy with `CloneOf` equal to the steward. It calls `StewardStore.RebindStewardIdentity` (honouring the unique `(tenant_id, device_id)` rule), `PendingRegistrationStore.ReassignPendingSteward`, revokes the certificates known so far in the same way, and approves the entry; the ordinary claim then signs the certificate with the original ID as CN and takes the existing record whose `DeviceID` now matches as the benign re-claim. Audit: `steward_identity_moved`. Only this and the completion of a repair change a record's `DeviceID`.

### Steward Capability Record (Issue #6310)

The capability record, the signing-form selection and the command-type gate below
are the controller's half of the steward command compatibility contract
([ADR-037](decisions/037-steward-command-compatibility.md)). The **support floor**
is the oldest steward release the controller must keep serving, currently v0.10.5
(`test/compat/steward-support.yaml`); `FloorProfile()` is what the controller
assumes for a connection that never declares. The floor applies to one connection
only, and for a floor steward the controller, not the steward, produces
"unsupported". The compat harness covers the type 14 (steward action) check at
controller-test level and the type 15 (advertise transport address) check at e2e
level; there is no e2e type-14 scenario. A floor steward connected to a controller
node that predates the declaration has no record, is treated as current and is
refused version 2 commands until it reconnects to an upgraded node (a one-time
window at the first rollout).

A steward declares which command types and signing payload versions its build
handles, and the named features of its build, in the first message of each
control-channel stream (see the
[steward operating model](steward-operating-model.md#capability-declaration-issue-6310)).
The controller keeps one record per connection, in two places:

- **In memory, on the node that owns the connection.** `registry.StewardConnection`
  holds the state (`pending`, `declared` or `floor`), the declared sets and a
  settled signal (`CapabilitiesSettled`) that closes the first time the state
  leaves `pending`. The receive loop updates it inline.
- **Durably, in the steward record** (`StewardRecord.Capabilities`, keyed to the
  connection ID). A node that does not own the connection reads this copy.

**State machine.** A new connection is `pending`. Its first valid declaration moves
it to `declared` and releases the settled signal. If no declaration arrives within
the grace period (`WithCapabilityGrace`, default `DefaultCapabilityGrace`, 5 s;
a per-connection goroutine that ends with the stream) it moves to `floor` and
releases the signal. A declaration after that moves `floor` to `declared` and calls
the callback set with `WithOnLateCapabilities` once. The first declaration on a
connection is final: a second one changes nothing and calls nothing. `FloorProfile()`
is command types 1 to 13 and signing payload version 1.

**Ordering in `ControlChannel`.** The durable reset to `pending` (connection ID and
connect time) runs synchronously in the registration path, before the connection is
registered, before the receive-loop goroutine starts and before any on-connect hook
runs, so a declaration sent immediately after the stream opens cannot be
overwritten by it. If the reset fails the connection is marked, stays `pending` in
memory, writes nothing durable, and no resolver ever uses the stored record of the
earlier connection.

**The receive loop does not block** (Issue #5120). The durable write
(`StewardStore.DeclareCapabilities`, a compare-and-set on the connection ID) runs
on a per-connection writer goroutine that keeps only the latest pending write, so a
slow store neither delays the next message nor lets an earlier state overwrite a
later one. A write from a stream that a newer connection superseded is refused by
the compare-and-set.

**Validation.** The declaration's `steward_id` must be empty or equal to the mTLS
identity; a mismatch is rejected and counted like any other identity mismatch.
Lists are untrusted: unknown command type numbers are dropped, duplicates removed,
and the lists capped (`MaxDeclaredCommandTypes`, `MaxDeclaredSigningPayloadVersions`).
Feature names are kept sorted and deduplicated, capped at `MaxDeclaredFeatures` (32);
a name that is empty, longer than 64 characters or holds a character outside
`[a-z0-9_]` is dropped, and a name this build does not know is kept but never asked
about. The kept features are part of the connection profile and the durable record.
A declaration left with no usable command type or version is ignored.

**Reading it.** `ControllerService.CapabilityProfile` returns the current profile
without waiting; `WaitCapabilities` waits until it leaves `pending` or the context
ends. On the owning node both read the in-memory state. On any other node they read
the durable record and `WaitCapabilities` polls it while it is `pending`. A steward
with no record reads as `pending`. A non-owning node cannot tell a record whose
reset failed from a current one; only the owning node fails closed in that case.

**Rollback tolerance.** An unknown `ControlMessage` payload is ignored and the
stream stays open (`TestUnknownControlPayloadIgnored`), so a controller rolled back
to a build without this message still accepts a steward that sends it.

**Current scope.** The recorder seam (`grpc.WithCapabilityRecorder`) is implemented
by `ControllerService` and wired into the controller server. Command signing reads
the record through `commands.CapabilityResolver` (see the Outbound Command
Contract) and waits on the settled signal only there. Nothing gates a command type
on the profile yet. The late-declaration recovery below is implemented in
`service.LateDeclarationReplay`; its `OnLateCapabilities` is the callback for
`WithOnLateCapabilities`. `features/controller/server/server.go` wires it: the
server-mode provider receives the callback through a late-bound relay
(`lateReplayRelay`, a no-op until bound), and `New` binds one
`LateDeclarationReplay` to the node's `*commands.CapabilityResolver` and the slotted
connect hooks the composite on-connect hook is built from, as soon as the resolver
exists. `wireCommandPublisherConsumers` gives the drain hook the same resolver
(`SetSigningResolver`) and the rejection recorder the drain hook's floor-sent tracker
with that resolver (`SetFloorSentTracker`). One resolver serves the publisher, the
dispatcher, the drain hook, the recorder and the replay. The wiring is exercised
through `server.New` and real client-mode providers by
`features/controller/server/capability_wiring_test.go`.

**Late declaration.** A current steward on a slow host can declare after the grace
period already settled its connection at the floor profile. Without recovery it
would stay on the floor profile for the whole connection, and a command signed for
it in the floor form (v1) would be refused. When the provider reports such a late
declaration, `service.LateDeclarationReplay` does two things, once per connection
(a second declaration on the connection does not call it again, and the replay
also keeps its own per-connection guard):

1. *Marks the commands sent in the floor form.* The drain hook
   (`PendingDeliveryDrainHook`) is the only sender that has a delivery row for a
   command it sends during the grace. Before it publishes a row it asks the
   resolver (`CapabilityResolver.Resolve`) for the connection's resolution; when
   the resolution is v1 for a connection that has declared nothing yet, it records
   the row ID in `FloorSentTracker`: in memory, per connection, bounded (1024 rows
   per connection, 4096 stewards, oldest dropped first), and dropped again if the
   publish fails. A command sent in v1 by any other path has no delivery row and is
   not tracked. On the late declaration each tracked row that is still `pending` or
   `delivered` is set to `rejected` with the detail
   `signing_form_refused_reissue` (`business.DeliveryDetailSigningFormRefusedReissue`):
   the stamped v1 refusal by a current steward is deterministic, so the controller
   knows the outcome without waiting for the response. Operator text: command was
   not run and must be re-issued. The detail is written by the controller and is not
   one of the steward's reason codes (`knownRejectionReasons`).
2. *Re-runs the replay set once.* `lateReplaySlots` in
   `features/controller/service/steward_connect_hook.go` is the explicit list:
   `signing_rotation`, `migration`, `drain`, `transport_address`. These are the
   hooks that sign. Lockdown, repair, routing, the registry upsert and the
   completion reconciler do not run again. Each hook in the set is idempotent: the
   signing-cert push finds the same fingerprint and writes nothing, the transport
   address handler returns nil for an unchanged address, migration only enqueues,
   and the drain replays only rows still `pending`. What they send is now signed for
   the declared profile.

The recorder and the drain hook agree with the replay whichever comes first.
`CommandRejectionRecorder` writes the same detail itself for an `unauthenticated`
response to a tracked row when the connection it was sent on has since declared; a
refusal from a connection that never declared is a real floor steward's and is
recorded as `unauthenticated`, and a row sent in v1 to such a steward with no
response is not rewritten. The drain hook does not write `delivered` over a row the
replay already marked.

*Residual.* The operator sees the distinct detail and re-issues the command. It
arises only when a current steward declares later than the resolve wait. A command
sent in v1 by a path with no delivery row is refused and is not marked. The
tracking is in memory, so a controller restart between the send and the late
declaration loses it; the steward's own refusal still reaches the recorder.

#### Command types outside the steward's profile (Issue #6313)

The controller never sends a command whose type the target connection's profile
does not list. For a steward on the floor profile that is steward action (type 14)
and advertise transport address (type 15): the floor lists types 1..13. The
steward therefore never receives them and never logs a signature rejection for
them. The same resolver that picks the signing version answers this
(`commands.CapabilityResolver.SupportsCommandType`, through
`types.CommandSupportSource`), from the same controller-held state: the live
connection on the node that holds it, the durable record on any other node. A
connection that has not declared is taken at the floor after the same bounded
wait. A type the controller does not know and a steward with no state are not
gated.

The refusal is reported where the command's tracking lives:

| Path | Outcome |
|---|---|
| Steward action (type 14), `Dispatcher` | Refused before signing. The job ends result code `unsupported` with the text "steward too old: it does not support this action" (`run.Manager.RecordJobUnsupported`), the queue entry is cancelled and the device released. A steward-reported `unsupported` keeps its own path through `RecordActionResult`. |
| Controller-originated command (advertise transport address, type 15), `TransportAddressHook` | Quiet skip: an Info log with the event `command_not_sent_peer_unsupported`, no error, no retry. |
| Any other `Publisher` entry point | `commands.ErrCommandTypeUnsupportedByPeer`; nothing is signed or sent. |
| Pending delivery row, `PendingDeliveryDrainHook` | Terminal: `DeliveryStatusRejected` with `business.DeliveryDetailCommandTypeUnsupportedByPeer` (`command_type_unsupported_by_peer`), shown as `delivery_detail` by the command record API. It is not retried on a later reconnect. |

A late declaration does not reopen a skipped or terminal item: the next connect
or the operator's re-issue sends it to the now-current steward.

### Tampered State (Epic #5621)

`tampered` is a durable steward status (`StewardStatusTampered`). It means the
steward reported a fault it cannot clear itself, or was admitted locked because it
could not trust its own identity. The controller keeps it visible, keeps hearing
from it, stops sending it anything automated, and leaves only an operator able to
end it. The steward side is in the
[steward operating model](steward-operating-model.md#failure-modes).

**State transitions:**

```
alarm ──► tampered ──► restore ──────────────► active (registered if it never heartbeated or connected)
                  ├──► repair ─► (steward repairs) ─► 10-min quiet window ─► active
                  │        └──► contested repair ─► tampered (restore | ban)
                  └──► ban ──────────────────────► revoked

broken-trust new identity ──► locked (tampered) ──► link ──► old identity continues
                                              └──► ban ───► revoked
```

**Entering `tampered`.** A heartbeat that carries any of the four exact tamper
codes (`tamper.data_dir`, `tamper.trust_downgrade`, `tamper.ca_mismatch`,
`tamper.security_profile`; an unknown `tamper.*` code does not count) moves the
steward to `tampered` from `registered`, `active`, `lost` or `archived` only. A
`revoked`, `deregistered`, `dormant`, `quarantined` or already `tampered` record is
unchanged, so an alarm can only lower trust. The caller is the steward bound to the
authenticated mTLS identity, so a steward can alarm only about itself. The status
write comes first; the transition is mirrored to the node-local registry, audited as
`steward_tamper_alarm` (codes, notification outcome and the `sender` that carried it), and the tenant's
administrators are emailed through the owning MSP's sender when it has a complete one, otherwise the controller-wide sender, at most once per steward per hour per node (every
transition is still audited). `tampered` survives reconnects and heartbeat recovery;
it is never hidden from default steward lists, and fleet health counts it with its
tamper codes.

**Telling the steward.** The lockdown predicate reads the durable status on every
call (nothing is cached, so every node sees a transition on its next call). When the
status cannot be established (a missing store, no steward record or a read error) it
returns an error and every consumer fails closed. The command gate refuses the
command with `ErrStewardStatusUnavailable` ("steward status unavailable: command
refused"), which is distinct from the tamper refusal `ErrStewardLockedDown`; steward
pulls and controller-originated stream requests refuse as the table below describes.
The controller sends `TamperState{locked}` as each control stream registers and again
on every transition (restore, return to trusted, entering `tampered`); a lookup error
is sent as locked. An offline steward learns on its next connect. For one steward, a node
finishes one read of the status and the send that follows from it before it starts the
next, so it never sends a `TamperState` from an older read after one from a newer read.

A restore handled by a node that does not hold the steward's control stream reaches
the steward through its heartbeats, with no message between the nodes. For a heartbeat
that reports `tamper.locked` or `controller.locked_down`, the node that holds the stream
reads the durable status (`Lockdown.OnReport`). When the status is `active` or
`registered`, it sends `TamperState{locked: false}`; for a read error or any other status,
such as `revoked`, `OnReport` sends nothing. While the steward keeps reporting the lock,
a node repeats this after an hour for `tamper.locked` and after 5 minutes for
`controller.locked_down`; it keeps this pace in memory only. `controller.locked_down` is
answered also when the pull was refused because the status could not be read. A lock that
the node itself sent after a failed lookup is not answered: it is settled when a later
connect or restore notification on this node reads the status, and it counts as any other
lock once `OnReport` has read the steward as `tampered`.

#### What `tampered` Blocks and Allows

| Traffic | While `tampered` |
|---------|------------------|
| Control-channel admission, heartbeats | **Allowed.** The steward must keep reporting; revocation and approval gates still apply |
| DNA inventory, logs and events, inbound uploads | **Allowed** (a locked steward sends host facts only) |
| Certificate renewal (`/refresh/complete`) | **Allowed** under the tenant's ordinary refresh policy, with no extra queueing reason. The response is the new client certificate and its issuer chain only: no CA, signing certificate, server certificate, transport address or identity fields. The status is unchanged and the issuance is audited as `steward_tamper_renewal` |
| Controller-pushed commands | **Denied by default.** The one allow-list `CommandLockdownPolicy` lets `execute_script`, `open_terminal`, `steward_action`, `observe_modules`, `sync_dna`, `reconnect` and `relay_response` through, and only when the context carries the operator-origin marker. `sync_config`, `push_signing_cert`, `push_steward_binary` and any type not listed are denied even from an operator. Every automated or controller-originated command is denied because it carries no marker. The dispatcher marks exactly one kind of library-script command: the one a person starts with run now of a script-run workflow (`script-run-<id>`), whose script step records the person from the run's recorded origin as `operator_principal` on its queue entries; a schedule, event, grant, API key or any other workflow run is never marked. A `relay_response` is never marked, so a locked steward gets no answer from the controller API. The relay also checks the steward's lockdown state before it serves each call: a locked steward's call is refused and its run's relay access ends, and a state that cannot be read refuses the call. A command to a locked steward names no API scope and gets no relay grant. A library-script command that is not marked is refused for a locked steward (job `refused`). A marked one goes to a locked steward only when the steward has declared it can run one while locked (`locked_library_run_v1`; otherwise the job ends `locked_run_unsupported`) and the queue entry records a person's run signature (`person_run_signature`, which the run step copies from the run's origin) that names the steward (otherwise the job ends `locked_run_unsigned`), binds no DNA-bound parameter (otherwise `locked_run_dna_parameter`) and has not expired (otherwise the job ends `expired`, not a locked-steward refusal, with the text `the person's signature for this run expired before it reached the steward; start the run again`; `dispatcher.endExpiredPersonRun`). A person's run is never re-queued (`completionMeta.shouldRetry` is false for an entry `dispatcher.isPersonRun` marks: one that records `person_run_signature`, readable or not, or an operator principal the dispatcher honours for a library script), so a failed attempt ends its job with that attempt's result. `QueuedExecution.RetryCopy` drops `person_run_signature` and keeps `operator_principal`, so a copy that reaches the dispatcher anyway is still a person's run without a signature: it is never sent, locked or not: for an unlocked steward the job ends `not_delivered` (`refuseUnsignedPersonRun`), for a locked one that can run library scripts `locked_run_unsigned` (`admitPersonRunSignature`), and in both cases a retry's text says an earlier attempt ran instead. The retry of an idempotent run no person signed is unmarked, so it is refused for a locked steward like its first attempt. The command then carries the person's proof (`run_signature_*`, or `webauthn_*` with the steward's roster manifest), the signed `targets`, `nonce` and `expires_at`, and exactly the signed parameter values; the steward verifies the proof itself. In the refused cases nothing is sent, only the controller assigns the code, and the entry is not sent again. A library-script command of a person's run goes to a steward that is not locked only when its entry records a readable signature (otherwise `not_delivered`), the steward has declared it verifies a person's run (`person_run_verified_v1`; otherwise the job ends `run_unsupported`) and the signature has not expired (otherwise `expired` with the same text); it carries the same proof, the signed values plus the controller-resolved value of each name in the signature's `controller_parameters` (none for a name the device resolved no value for; the steward then runs without it), and those names as `controller_parameters` (`dispatcher.BuildPersonRunParams`), beside the publisher signature. Any other library-script command to a steward that is not locked is unchanged. The gate runs before the registry lookup, so a locked steward attached to another node is refused and never forwarded. Refusals are audited as `command_refused_locked_down`; each operator command let through as `operator_command_to_locked_steward`. A command to a steward whose status cannot be read is refused with `ErrStewardStatusUnavailable` and nothing is sent; it is not a tamper lockdown. The refusal is audited under the same action with reason `lookup_failed` and logged as `Command refused: steward lockdown status unavailable`. A batch step counts such a steward as failed, while a tampered steward is refused and skipped. The script dispatcher frees the device slot and leaves an `execute_script` entry in the queue, where a later dispatch cycle for the device tries it again, and ends a `steward_action` as failed |
| Config fan-out and push | **Excluded**: config fan-out skips a steward whose status is `tampered` |
| Steward-initiated pulls: `SyncConfig`, `FetchModuleBundle`, the controller-to-steward half of `BulkTransfer`, `IssueInitialCredential` | **Refused** with the typed `FailedPrecondition` error `controller.locked_down` (domain `cfgms.io`), which the steward tells apart from an identity rejection and answers by entering report-only. A lookup error refuses too |
| Controller-originated requests over a steward-opened stream (`TelemetryRequest`, osquery queries) | **Run only with the operator-origin marker**; otherwise `ErrStewardLockedDown`. The marker does not open osquery on a locked host: the steward closes its `OsqueryQuery` stream when it goes into report-only mode and opens none while it is in it, so an operator cannot query it this way |
| Ordinary identity move | Refused (`STEWARD_NOT_ACTIVE`); only a locked-copy link, restore or ban ends the state |

The operator-origin marker is set only by `commands.NewOperatorOrigin` for an
operator-submitted dispatch, an operator terminal, or the entry of a person's run now of a script-run workflow (the dispatcher honours a library entry's principal only when its workflow is `script-run-<its script>` with a step-scoped pin; `relay_response` is denied to a locked steward outright), and a test pins the set of
non-test callers. For a locked target the controller attaches the signer
certificate chain, with the root as the last element, to the command (outside the
signed payload; the steward validates it itself and never trusts it because it
arrived). A command whose chain cannot be built is not sent. Commands to a steward
that is not locked carry no chain.

#### Restore, Repair and Ban

All verbs are tenant-scoped, require AssuranceStrong (admin mTLS or a
passkey-elevated session), act only on a `tampered` steward (`409 STEWARD_NOT_TAMPERED`
otherwise), store an optional `reason` (at most 500 characters) in the audit event,
and race through one compare-and-swap on the status, so exactly one of two parallel
verbs wins.

| Verb | REST | `cfg` | Effect |
|------|------|-------|--------|
| Restore | `POST /api/v1/stewards/{id}/tamper/restore` (`steward:tamper-restore`) | `cfg steward tamper restore <id>` | `tampered` → `active` (`registered` if it never heartbeated or connected), traffic resumes, the steward is sent `TamperState{locked: false}`, audited `steward_tamper_restored` |
| Repair | `POST /api/v1/stewards/{id}/tamper/repair` (`steward:tamper-repair`) | `cfg steward tamper repair <id> [--approve-loss <codes>]` | Signs and delivers a `RepairRequest` (below) |
| Repair status | `GET /api/v1/stewards/{id}/tamper/repair` | `cfg steward tamper repair-status <id>` | Latest repair: `waiting`, `running`, `completed`, `restored`, `failed`, `refused_data_loss`, `cancelled` or `contested`, with who requested it, approved loss codes and outcome codes |
| Ban | `POST /api/v1/stewards/{id}/tamper/ban` (`steward:tamper-ban`) | `cfg steward tamper ban <id>` | Status → `revoked`, every client-certificate serial revoked, the live control stream closed, audited `steward_tamper_banned`. A failed revocation puts the steward back to `tampered` so the ban can be retried. It affects only the identity named |

A ban revokes the certificates that [Records of Steward Certificates](#records-of-steward-certificates)
describes. When only the current certificate is not known, the ban stays in force and the
request answers `409`.

**Restore is refused while the fault is live.** If the steward's last heartbeat
inside the previous 5 minutes still carries a tamper code, restore returns
`409 fault_still_reported` with the codes and audits `steward_tamper_restore_refused`.
No request field overrides it; such a steward is repaired or banned. A latched
steward reports its fault code until the controller has acknowledged the lock with
`TamperState{locked: true}`, also when the fault is already gone, so a fault that
clears early still raises the alarm. Once the lock is acknowledged and the local
fault has cleared it reports `tamper.locked`, which is not a tamper code, so it is
restorable. A `tamper.trust_downgrade` counts as cleared only after the steward has
started again and has proven that its trust source is at least as strict as the one it
enrolled with; until then every heartbeat carries that code
([steward operating model](steward-operating-model.md#clearing-a-trust-downgrade)).
A locked copy that names an old identity cannot be restored as a new one
(`409 LINK_REQUIRED`): it is linked or banned. A restored steward that reports a tamper code again
returns to `tampered` on its next heartbeat.

**Repair delivery.** The request is accepted with `202`: the operator's approval must
equal exactly the loss set the steward last reported (`409 loss_approval_required`
with the codes otherwise; unknown codes are `400`), the request is stored as a
single-use nonce plus audit events (`steward_tamper_repair_requested`, `..._running`,
`..._failed`, `..._completed`, `..._cancelled`), signed over (steward ID, repair ID,
loss digest, expiry) with the command signer, valid for 7 days, and sent at once to a
connected steward or on its next connect (`DeliverPendingRepair`). A new request
cancels the previous unresolved one; a ban that wins the race cancels the request.

**Repair completion.** The steward finishes through the refresh-complete endpoint
addressed to its old device ID. In order, aborting with nothing swapped on any failure:
revocation, status and format checks; both identity-key proofs against the **current**
stored key (so a holder of a stolen certificate cannot burn the nonce); consume the
single-use nonce; compare-and-swap rebind of the record to the new device key
(`RebindStewardIdentityIf`, so of two completions against the same key exactly one
succeeds); revoke the steward's certificates **before** the new CSR is signed (the new certificate
shares the steward's CN); evict the live stream; sign the CSR. The response carries the
certificate and issuer chain only. The completion is audited with its source address
and kept for 24 hours so a lost response is retried with the same key.

**Return to trusted and contested repairs.** Two guards read the audit events, so every
node reaches the same decision:

- **Quiet window.** `HandleRepairHeartbeat` moves the steward `tampered` → `active`,
  audits `steward_tamper_repaired` and sends `TamperState{locked: false}` only on a
  heartbeat that reports `repair.completed` for the latest repair, carries no tamper
  code, and arrives on a stream authenticated by the **new** serial, after 10 minutes
  have passed since the completion with no contested signal.
- **Contested (`repair.contested`).** For 24 hours after the completion, any use of a
  retired credential marks the steward `tampered` again, cancels a pending repair,
  audits `steward_tamper_repair_contested` with its source, and emails the tenant's
  administrators. Sources: `revoked_serial` (a connection on a revoked serial; armed
  once the first connection on the new serial was recorded as
  `steward_tamper_repair_new_serial_seen`, or after the quiet window), `retired_key_refresh`
  (a refresh that proves possession of the retired key), `clone_of` (a registration
  naming the steward) and `identity_conflict`. It stays `tampered` until an operator
  restores or bans it; a later healthy heartbeat does not clear it.

Accepted residual: when two parties hold identical keys no protocol can tell them
apart, so the first valid completion wins. A thief who wins and whose victim host
stays offline for the whole watch window is treated as trusted after the quiet window.
The compensating controls are the completion audit event with its source address, the
immediate administrator notice on any retired-credential use, and the always-available
ban.

#### Locked Admission After Broken Trust

A registration that carries `clone_reason: broken_trust` is admitted **locked**: after
the approval hook approves it, the controller issues a credential, writes the steward
record with status `tampered`, and writes a pending entry that records `clone_of`.
The new identity receives nothing but the credential until an operator ends it.

- `clone_of` is kept only when it names an existing steward in the **registration
  token's tenant** (the tenant is never taken from the request) and no other pending
  entry already names that old ID. Otherwise the identity is admitted with no old ID and
  the response is identical. A registration naming a banned (`revoked`) steward as
  `clone_of` is refused (`403`).
- Each registration token may have at most 5 pending locked admissions
  (`429` beyond that, audited as `registration_rejected` with `locked_admission_cap`).
- Admissions are audited as `steward_locked_admission`; one notification covers all
  locked admissions on a token in a one-hour window
  (`steward_locked_admission_notified`, which records the `sender`: `msp`, `platform` or `none`).

**Link** (`POST /api/v1/stewards/{id}/identity/move` with the locked copy's
`pending_id`; `cfg steward move-identity <id> --to <pending-id>`; AssuranceStrong):
the copy is retired and its credential revoked, the old record is rebound to the copy's
device identity, the old ID's own credentials are revoked, and the pending entry is
pointed at the old ID, approved, then superseded so it can never be claimed. Every step
is idempotent and audited (`steward_identity_link_step`), a failure up to the approval
leaves the old record as it was, and a retry completes a link that stopped part-way. If
the old record heartbeated or connected within 10 minutes the machine holding it may be the real one,
and the request needs `"confirm_live": true` (`409 CONFIRM_LIVE_REQUIRED` otherwise,
audited `steward_identity_link_refused`). The old record keeps its current status until
it is restored. **Ban** the locked copy with the tamper ban verb, which revokes only the
copy.

### Steward Tracking

For each steward, the controller tracks:

| Data | Source | Update Frequency |
|------|--------|-----------------|
| Identity (ID, tenant, group) | Registration | Once |
| Connection status | Heartbeats | Configurable interval |
| Last heartbeat | gRPC heartbeat calls | Configurable interval |
| Health status | Heartbeat payload | With each heartbeat |
| Compliance status | Convergence result reports | After each convergence run |
| DNA aggregate root | Heartbeat payload | With each heartbeat |
| DNA fragments | Full sync (initial) or partial-sync deltas (data plane); stored **versioned/append-only** | On root mismatch, initial registration, or as changes occur |
| Steward version | Heartbeat `Version` field + `steward.version` DNA attribute | With each heartbeat and DNA delta |
| Performance metrics | Steward metric uploads | Periodic + on-demand |

A full sync of DNA fragments, or a DNA change event that carries them, sets the aggregate root that
the controller node expects in the steward's heartbeats. When the store write of that DNA fails, the
node logs the write error and expects no root (`ForgetExpectedDNAHash`), so any well-formed root in a
later heartbeat to that node counts as a mismatch, which requests a full sync. When two syncs of one
steward end together on a node, the result of the last accepted one counts. While syncs keep
failing, a root that stays the same is requested once in the sync-request interval (2 minutes by
default) and a changed root at once. Until a sync is stored, the stored DNA can be older than the
device.

Every committed DNA fragment set (full sync or partial-sync delta) is also written
into the entity graph by `pkg/entitygraph/writers/dnasync.Writer`, chained onto
`features/controller/transport.DNAHandler` via `WithEntityGraph` (Issue #4444,
ADR-022 §9). The write is additive: it runs after the fragment manifest commit
and a write failure logs a warning without failing the steward's stream or
rolling back the manifest. Host-scoped fragments land under
`host:<mTLS-verified peer>`; a clustered VM lands under `cluster:<name>/vm:<name>`
only when the controller's `dnasync.ClusterMembership` verifier corroborates the
peer's claimed cluster membership from controller-side state — an unset verifier
denies every cluster claim and the VM is recorded under its reporting host instead.

#### Bulk lane (per-object fragments)

Per-object fragments (one per directory user or group, for example) travel on a
second lane, separate from the host lane above (Issue #5554). The steward reports
`dna_bulk_root` on the heartbeat Metrics side-channel; `Server.Start` wires it
through `heartbeat.Service.SetOnBulkRoot` to `DNAHandler.HandleHeartbeatBulkRoot`.
The stored side is `transport.BulkManifestStore`, a durable manifest sharded into
256 buckets per steward, wired with `DNAHandler.WithPartialSync` and the signed
command publisher.

A heartbeat whose bulk root differs from the stored one starts a round on the
node that received it. Each step is triggered by the previous reply:

1. `bulk=buckets` — the steward returns its 256 bucket roots. They must hash to
   the heartbeat root. The controller compares them to the stored bucket roots.
2. `bulk=manifest` — for the differing buckets, 16 at a time. Each bucket's
   entries must hash to the root the steward advertised for it. The diff yields
   changed or new ids and removed ids.
3. `bulk=fragments` — changed and new ids in batches of at most 2,000. Every
   fragment is re-hashed from its canonical bytes and must match the manifest
   hash the steward declared. For each verified batch the directory membership
   sink (`MembershipSink.ApplyBatch`) runs first, then the manifest commit, then
   the entity-graph write. A sink failure leaves the batch uncommitted; the next
   round re-diffs and fetches it again, with no pending marker.
4. After the last batch the controller recomputes the bulk root from the stored
   manifest minus the removed ids. It must equal the heartbeat root. Only then
   are removed ids passed to the sink, retracted from the entity graph
   (`Writer.RetractFragments`, which withdraws only this reporter's assertions
   and leaves another reporter's observation of the same entity), and deleted
   from the store. A mismatch commits nothing beyond the batches already
   verified, and the next heartbeat retries.

Bounds. A steward can force at most one round per 60 seconds and 20 per hour, and
one round runs at a time per steward. A round with no progress for 60 seconds is
replaced by the next heartbeat; this is how a round abandoned by a reconnect to
another node ends. Commands go only to the node that received the heartbeat.
A fragment is accepted only if its id was requested in the current batch, its
kind prefix is a per-object kind owned by an approved manifest
(`ListPerObjectKinds`, from `moduleManifestAdapter`), and it fits 2,000 fragments
and 8 MiB per delta, 1 MiB per fragment and 250,000 stored per steward. A missing
or failing kind lookup, or an unknown steward tenant, starts no round (fail
closed). Fragments of directory kinds reach the sink only when the directory
authority verifier accepts the peer for the fragment's domain.

The host lane is unchanged and off: `HandleHeartbeatRoot` starts no round unless
`DNAHandler.WithHostPartialSync(true)` is called, and the host-lane caps
(`maxDNATransferFragments`, `maxDeltaFragments`, `maxDNAFragmentBytes`,
`maxDeltaCanonicalBytes`, `maxDeltaStreamBytes`) keep their values.

Controller startup also constructs two further entity-graph writers against the
same provider (Issue #4413): `pkg/entitygraph/writers/tenantsync.Writer` mirrors
the tenant hierarchy as `tenant:*` entities and `contains` edges (ADR-022 §7),
and `pkg/entitygraph/writers/correlator.Writer` asserts cross-tenant `same-as`
edges between entities that share a normalized MAC address (ADR-022 §3). Both
run on a periodic sweep — a tenant-CRUD hook was considered for tenantsync and
rejected: no hook point exists today at the tenant store's create/update/delete
call sites, and instrumenting every one would be new plumbing beyond what this
wiring required. `Server.Start()` starts each sweep (tenant-sync every 5
minutes, correlator every 15 minutes) via a shared `entityGraphPeriodicSweeper`
helper parameterized over the sweep function and interval, and `Server.Stop()`
cancels and drains both before the entity-graph provider closes. Each sweep
holds its own cluster-singleton lease (`entitygraph-tenantsync`,
`entitygraph-correlator`) built by `ha.Manager.NewBackgroundLoopLease` and
invoked through `lease.SingletonJob.RunIfLeader`, so exactly one node sweeps per
tick (ADR-031 Decision 4). That gate is load-bearing rather than cosmetic: in
cluster mode the entity graph is a single shared Postgres instance, the
correlator's sweep is O(fleet size) (ADR-022 §9), and concurrent full-tree
tenant snapshots would contend on the same claim-scope retraction. Neither writer
sets `owning_tenant` on the entities or edges it asserts — ADR-022 §7 is
explicit that authorization never uses graph traversal, so these cross-tenant
writes change graph structure only, never access control.

### Heartbeat Monitoring

The controller monitors steward heartbeats to detect connectivity loss:

- Stewards send heartbeats at a **20 s base interval with ±10 s uniform per-tick jitter** (effective interval always in [20 s, 30 s) — see the [steward operating model heartbeat timing](steward-operating-model.md#heartbeat-timing) for rationale)
- The controller marks a steward **offline after 60 s of silence** (`StewardOfflineTimeout`, epic #1664) — this is 3 missed heartbeats at the 20 s base, providing tolerance for transient network blips. The steward's record becomes `lost` when it is that silent too (see [who writes `lost`](#who-writes-lost))
- Disconnected stewards continue operating independently — the controller simply loses visibility until the steward reconnects
- On reconnect, the steward resyncs queued reports and the controller rebuilds its view

**Two distinct timeout thresholds — do not confuse them:**

| Field | Default | Purpose |
|-------|---------|---------|
| `StewardOfflineTimeout` | 60 s | Marks a steward offline after extended silence (epic #1664). Used by `checkStaleHeartbeats` for the heartbeats this node received, and by `heartbeat.RecordSilent` for the durable record. |
| `HeartbeatTimeout` | 15 s | HA-failover detection threshold (Story #198, <15 s). Scoped exclusively to controller-HA scenarios. |

These fields must remain distinct. `HeartbeatTimeout` is intentionally short for fast HA-failover detection and must not be used for steward-liveness decisions.

### Per-Tenant Ingest Admission Control (Issue #3759, ADR-031 Decision 6)

Steward ingest is admission-controlled per tenant by
`pkg/transport/tenantqueue.TenantQueue` — a per-tenant concurrency
semaphore, `MaxConcurrentPerTenant` (32) in-flight slots per tenant, non-blocking
`Acquire`/`Release`. Five entry points are gated on a cell: **connect**
(`Register`), **heartbeat** (`ControlChannel`'s Heartbeat message), **event**
(`ControlChannel`'s Event message, with its own queue and a per-stream
in-flight limit), **DNA sync** (`SyncDNA`), and **bulk transfer**
(`BulkTransfer`).

Three `TenantQueue` instances are constructed in
`features/controller/server.New` (`features/controller/server/ingest_admission.go`),
split by how much the controller trusts the bucket key each path uses:

| Instance | Paths | Bucket key |
|----------|-------|------------|
| `connectHeartbeat` | connect, heartbeat | server-verified (see below) |
| `events` | steward events | server-verified, same key as `connectHeartbeat` |
| `dnaBulk` | DNA sync, bulk transfer | DNA: first chunk's `tenant_id` (wire data). Bulk: mTLS peer CN |

- **Connect** (`pkg/controlplane/providers/grpc.transportServer.Register`):
  `Acquire`/`Release` bracket the RPC from just after the registration-token
  tenant-binding check to the return. A saturated tenant gets
  `codes.ResourceExhausted`; other tenants are unaffected.
- **Heartbeat** (`transportServer.ControlChannel`, the `Heartbeat` case):
  the tenant slot is taken before dispatch and held until every heartbeat
  handler for that message has returned (a handler panic is recovered and still
  releases it). A stream also has at most one heartbeat in flight. A saturated
  tenant or stream has that heartbeat dropped, counted in
  `ControlPlaneStats.HeartbeatsDropped` and logged (stream stays open, receive
  loop never blocks).
- **Event** (`transportServer.ControlChannel`, the `Event` case,
  `grpc.WithEventAdmission`): takes a slot from the separate `events` queue,
  keyed on the same server-side bucket as heartbeats, so slow event handlers
  from one tenant cannot use up its connect or heartbeat slots. Each stream may
  also have at most `maxInFlightEventsPerStream` (8, a quarter of the tenant
  limit) events in flight at once; that bounds concurrent handlers, not the
  event rate. Both slots are held until every handler for the event has
  returned. Events over either limit are dropped, not queued, and counted in
  `ControlPlaneStats.EventsDropped`. The per-stream limit applies even when no
  gate is configured. Drop warnings are rate-limited per stream: the first is
  logged, then at most one line per 30 seconds with the number of drops since
  the last line.
- **DNA sync / bulk transfer** (`features/controller/transport.DNAHandler` /
  `BulkHandler`): unchanged by #3759 — `Acquire` on the first chunk, `Release`
  deferred for the RPC's duration. This is the pre-existing mechanism the connect
  and heartbeat paths above compose with, by reusing the same type, the same
  limit and the same acquire/release discipline.

The gRPC provider declares its own narrow `TenantAdmission` interface
(`Acquire`/`Release`) rather than depending on the queue type; `*TenantQueue`
(`pkg/transport/tenantqueue`) satisfies it structurally with no changes.
`grpc.WithTenantAdmission(queue)` injects the gate — nil (the
default) disables admission control entirely, matching pre-#3759 behavior.

**Why two instances and not one.** A shared queue makes the bucket key an
authorization-relevant input: whoever can name a bucket can pin all 32 of that
bucket's slots. The DNA handler takes its key from the first chunk's
`tenant_id`, which is unverified wire data, and holds the slot for the life of
the RPC. Were connect and heartbeat to share that instance, a steward with a
valid certificate — CLAUDE.md's threat model assumes stewards run on hosts that
may be compromised — could open 32 concurrent `SyncDNA` streams naming a
**victim** tenant, trickle chunks to hold the slots, and thereby have the
victim's `Register` calls rejected and its heartbeats dropped fleet-wide, making
the victim's whole fleet look stale. The same sharing would also let unbounded,
unvalidated tenant strings into a `sync.Map` whose entries are never evicted.
Keeping the wire-keyed paths on their own instance bounds that flood to the DNA
and bulk paths, exactly as it was before connect and heartbeat were gated. The
split is by key trust level, not by path count: a further path may join
`connectHeartbeat` only once its key is derived server-side the same way.

**The connect/heartbeat bucket key is always server-verified, never the wire's
`tenant_id`.** `creds.tenant_id` and `heartbeat.tenant_id` are never inputs to
it. `Provider.admissionBucket` resolves the key in this order:

1. the tenant the caller has proven server-side — the tenant the registration
   token is bound to, from the `RegistrationTokenStore` lookup (connect only,
   which is why the binding check runs *before* `Acquire`);
2. the tenant the controller's own fleet record reports for the mTLS-verified
   certificate CN, via `StewardTenantResolver`
   (`grpc.NewStewardStoreTenantResolver` over `business.StewardStore`, wired in
   `server.New`). The ControlChannel resolves this **once at connect** and
   reuses it for every heartbeat on the stream, so the per-heartbeat path does no
   store lookups;
3. otherwise the mTLS-verified CN itself, in the reserved `steward-cn:`
   namespace — a still-bounded key (one per certificate this controller's CA
   issued) used when the steward has no fleet record yet or the resolver is
   unavailable. Admission is a fairness control, not an authorization decision,
   so a resolver outage degrades to per-steward buckets rather than refusing
   traffic.

A candidate key is additionally rejected by `validAdmissionTenantID` unless it is
1–128 bytes of `[A-Za-z0-9._/-]`; a rejected value falls back to the `steward-cn:`
bucket. `TenantQueue` entries are created lazily and never evicted, so its
documented bound ("number of active tenants") holds only while the key space is
server-controlled and bounded — that is what this validation, the server-verified
sourcing, and the instance split preserve for the connect/heartbeat gate.

### IP-Trust Establishment

The controller promotes a steward's source IP to **trusted status** only after it has been continuously healthy for at least the configured threshold (default: **30 minutes**). This is implemented by `IPTrustEvaluator` (`features/controller/registration/ip_trust_evaluator.go`, Issue #1694).

**Mechanism:**

1. Each heartbeat from a healthy steward triggers `RecordLiveness(tenantID, stewardID, ip, healthy=true)` via the `TrustEvaluator` wired into the heartbeat service.
2. The evaluator maintains an in-memory per-(tenantID, ip) timer recording the first time a healthy liveness event was seen.
3. When `now − firstSeen ≥ threshold`, the evaluator calls `store.AddTrustedRange(tenantID, ip+"/32", false)` and clears the timer.
4. When the steward goes offline (`healthy=false`), the timer is reset. The IP must sustain liveness from scratch before trust is granted.

**Sandbox-detonation resistance:** Analysis environments (VMs, containers) that auto-detonate after 3–15 minutes cannot sustain the 30-minute liveness window. Their IP is never promoted to trusted status.

**Failure-safe restarts:** The in-memory timer is intentionally non-durable. After a controller restart the 30-minute clock resets, but existing trust entries in the `IPTrustStore` survive. This is fail-safe — the timer reset only delays trust establishment; it never revokes already-trusted IPs.

**Configuration:** `registration.ip_trust_threshold` (YAML duration, default `30m`). The threshold is configurable per deployment; the default of 30 minutes is chosen to be well above sandbox lifetime (3–15 min) while remaining practical for legitimate registrations.

| Parameter | Default | Purpose |
|-----------|---------|---------|
| `registration.ip_trust_threshold` | 30 min | Continuous liveness required before IP is trusted (Issue #1694) |
| `registration.ip_trust_dark_window` | 30 days | Inactivity period before a trusted IP range is auto-revoked (Issue #1697) |
| `registration.pending_review_timeout` | 5 days | Maximum time a pending registration may await operator action (Issue #1697) |
| `registration.enrollment_link_ttl` | 72 hours | Validity window for a single-use passkey enrollment magic link (Issue #2966) and for an approved agent enrollment key (Epic #6825) |

### IP-Trust Dark-Window Expiry (Issue #1697)

A trusted IP range is automatically revoked after 30 consecutive days with no registrations and no healthy stewards from that range (the **dark window**). The sweep is performed hourly by `IPTrustExpiryJob` (`features/controller/registration/ip_trust_expiry.go`). In a multi-node cluster, only the node holding the `controller-ip-trust-expiry` lease runs a given sweep cycle — see [Background-Loop Singleton Scheduling](#background-loop-singleton-scheduling-issue-3762-adr-031-decision-4).

**Exemption:** Pre-seeded entries (`PreSeeded: true`) are never auto-revoked. Operator-owned ranges added via `cfg registration ip-trust add --pre-seeded` can only be revoked explicitly with `cfg registration ip-trust revoke`.

**Activity tracking:** `RecordHealthySteward` (called on every healthy steward heartbeat) updates the `last_activity` timestamp on the matching CIDR entry. A registration attempt from an already-known IP also counts as activity. An entry whose `last_activity` is older than the dark window is revoked on the next sweep.

**Idempotency:** Revoking an already-revoked entry is a no-op.

### Pending-Registration Expiry (Issue #1697)

Pending registration entries that have not been acted on within 5 days are automatically marked `expired` by `PendingExpiryJob` (`features/controller/registration/pending_expiry.go`). The sweep runs hourly and delegates to `PendingRegistrationStore.ExpireStale`. In a multi-node cluster, only the node holding the `controller-pending-registration-expiry` lease runs a given sweep cycle — see [Background-Loop Singleton Scheduling](#background-loop-singleton-scheduling-issue-3762-adr-031-decision-4). The manual-review workflow's own pending-expiry sweep (`ManualReviewApprovalHook`) is a separate loop with its own lease; see that section.

Expired entries are visible via `cfg registration pending` (status `expired`). They cannot be approved or denied after expiry; the steward must re-register to obtain a fresh pending entry.

### Commands

The controller can send commands to stewards over the gRPC control plane service:

| Command | Purpose |
|---------|---------|
| `sync_config` | Tell steward to fetch its latest cfg now (optimization — each scheduled convergence run of the steward also [asks for a changed cfg](steward-operating-model.md#scheduled-configuration-check)). Save = Deploy issues this command to the stewards of the written tenant. |
| `sync_dna` | Request fresh DNA collection and upload |
| `reconnect` | Instruct the steward to reconnect to the controller (used during HA failover) |
| `execute_script` | Run an ad-hoc script (outside the cfg). `CommandExecuteScript` in `pkg/controlplane/types`; the controller dispatcher (`features/controller/dispatcher`) signs and sends it, the steward handles it in `features/steward/commands`. Reachable via the REST API as an inline command (`POST /api/v1/runs/command`) and, for a library script, only as the run a workflow script step starts (a run-now of a library script, which `cfg steward run-script --version <exact version>` and the web script run panel start through the script version's one-step workflow, or a trigger of that workflow). |

| `steward_action` | Perform one verb from the steward's closed allowlist (`service.start`, `service.stop`, `service.restart`) against a typed target, authorized by an operator-signed envelope. `CommandStewardAction` in `pkg/controlplane/types`; the same dispatcher signs and sends it, the steward verifies the envelope and acts in `features/steward/commands`. See [Steward Actions](#steward-actions-in-the-execution-queue). |

Commands are fire-and-forget with completion tracking — the controller publishes the command and monitors for completion/failure events.

A caller that needs the result publishes the command with a completion callback and a timeout (`PublishCommandWithCallback`, `PublishCommandWithSignerAndCallback` in `features/controller/commands`); rolling batch jobs, steward upgrades and the signing-certificate migration do. The command stays pending until one of two things happens, and at most one of the two callbacks runs, once:

- the target steward reports `command_completed` or `command_failed`: the completion callback runs with that event. Only an event whose transport-authenticated steward identity equals the command's target resolves the command; an event from any other steward, or without a steward identity, is ignored and logged as a warning, and the timeout stays armed;
- the timeout elapses first: the timeout callback runs, and a completion that arrives afterwards is not delivered.

`command_received` is the steward's acknowledgement that it accepted the command and started work. The controller logs it; it does not resolve the pending command, and the timeout stays armed until a terminal event arrives. A steward that acknowledges a command and then goes silent is therefore reported to the caller as timed out.

**Operator-signed execution of inline commands.** `POST /api/v1/runs/command` runs an inline command only under an operator proof over the envelope (content, shell, targets, nonce, expiry). It accepts exactly one of two proofs; a request with both or neither is refused with `INVALID_SIGNATURE`:

- an **X.509** operator signature (request key `signature`), which `cfg` produces with the operator signing certificate;
- a **WebAuthn** operator proof (request key `webauthn`), which the web console produces with a fresh, per-action passkey tap: `POST /api/v1/operator-payload/sign/begin` resolves the selector into frozen targets and issues the challenge, and `sign/finish` returns the assertion. The controller verifies it over the envelope for any number of targets, requires the credential to belong to the authenticated principal, bounds the expiry by `operatorpayload.ActionEnvelopeMaxTTL`, and attaches the per-steward roster manifest to each queued command. The assertion is forwarded intact; the controller never re-signs it.

Each steward re-verifies the proof it receives. Under `requireSignedAdhoc` the dispatcher sends a command only when it carries the full `signature_*` set or the full `webauthn_*` set (including `webauthn_manifest`).

**Where the X.509 signer roster comes from.** A steward accepts an X.509 operator signature only when the certificate's serial is in `authorized_x509_signers` of the signed manifest it fetches, and any node of a cluster can serve that manifest. A certificate directory belongs to one node, so every issued account-bound payload-signing certificate is also recorded in the controller's secret store, which all nodes share (`features/controller/api/signing_certificate_records.go`). There is one record per serial. It holds the public certificate, the serial and the owning account's ID, never a private key.

- **Written at issue.** `POST /api/v1/signing-credential/request`, the collect of a credential request and `POST /api/v1/credential-renewal` write the record. When the record cannot be written, the new certificate is revoked and the request fails. When the revocation fails as well, the certificate is deleted from the node's certificate directory. Collect and renewal bind the certificate to its account first and record it last: a request whose bind fails writes no record, and when the record cannot be written the node also tries to remove the binding. That removal is best effort: when it fails, the failure is logged and the binding may stay on the account.
- **Written at start.** Each node, when it starts, records every unexpired account-bound payload-signing certificate in its own certificate directory that has no record. A certificate issued before records existed is therefore known to every node once the node that holds it has started with this version. A failure is logged as a warning and does not stop the start.
- **Read on every node.** The roster, `GET /api/v1/certificates`, `GET /api/v1/certificates/{serial}` and `POST /api/v1/certificates/{serial}/revoke` read the records together with the node's own certificate directory, and count each serial once. The roster still lists only unexpired certificates whose account is enabled and holds `operator-payload:sign`.

A certificate without the payload-signing marker or without an account binding has no record of this kind; the certificate routes read it from the certificate directory of the node that serves the request. Steward certificates have records of their own ([Records of Steward Certificates](#records-of-steward-certificates)), which these routes and the roster do not read.

An inline command is a duplicate only when its device, text, shell and parameters are all the same as those of an execution the device's queue holds and has not yet sent. The queue's de-duplication key of an inline command (`QueuedExecution.dedupKey`) is a digest over the device, parameters, shell and text; only the digest is stored, and the text never appears in a log or an error. The operator, signature, nonce, target list and timeout are not part of it. Two different commands for one device, or one command in two shells, are therefore separate executions and both run. When `run.SynthesizeCommandRunForDevices` meets a duplicate, nothing is queued for the new run's job: the job ends `cancelled` with result code `deduplicated` and a completion time, exactly as for a library script run (see "A duplicate run ends at once" below), and once the run is `running` it is recomputed, so a run whose every job was a duplicate ends `cancelled`. A failure to record that outcome rolls the run back like any other synthesis failure, and the rollback never cancels the other run's queue entry. An inline command queued by the previous controller version keeps its old key, so one identical command queued after the upgrade is not de-duplicated against it and both run.

A script job whose queue entry expires ends with a trace, for an inline command and a library script run alike. `run.SynthesizeCommandRunForDevices` and `run.StartScriptStep` write the marker `job_send_tracked` (`scriptmodule.MetaJobSendTracked`) into the metadata of every execution they queue; the marker is not sent to the steward and is not part of the de-duplication key. Before the dispatcher first sends an execution that carries the marker, it stamps the job's `dispatched_at` (`run.Manager.MarkScriptJobSent`, a compare-and-set on a `pending` job with no stamp; the job stays `pending`), and a later send leaves the stamp as it is. A failure to stamp means the command is not sent: its grant ends as not sent and the queue sends the entry again later. When the send that set the stamp fails because the steward is not connected, is locked down or its lockdown status cannot be read, nothing left the controller and the stamp is cleared (`run.Manager.ClearScriptJobSent`); after any other send failure it stays, since the command may have reached the steward. When the dispatcher queues the retry of an idempotent run, the retry's execution ID is recorded on the job (`run.Manager.RecordJobRetry`). The poll-loop sweep on every node (`run.Manager.ExpireScriptJobs`, called next to the steward-action sweep) reads each script job still `pending` past the queue's maximum age (24 hours by default) and looks up its queue entry by execution ID. When that entry is `expired`, carries the marker and names the job and its device, the job ends `no_result` ("sent, no result reported": the command may have run) if it was stamped, and otherwise `expired` with the stored detail "expired in the queue, no record that it was sent" (`run.ScriptExpiredDetail`, kept in the job's `stderr`; a node of an earlier release sends without stamping, so the controller does not claim the command did not run). Either way the job gets a completion time and the run is recomputed; an expired or `no_result` job counts as failed. The transition is a compare-and-set: `expired` applies only while the job is `pending` with no stamp (`ExpireUnsentJob`), so a job stamped meanwhile ends `no_result` (`ExpireJobIfStatus`), and only the node whose update changed the row ends the job's relay grant, frees the device slot, recomputes the run and logs `script_job_<result code>` (for example `script_job_expired`), and a job that already ended is never changed. A job whose entry is still queued or dispatched waits until the entry ends.

An entry that was sent and not acknowledged reaches its end through queue maintenance (`ExecutionQueue.performMaintenance`, every 5 minutes on every node). A dispatched entry older than the dispatch timeout (1 hour by default) goes back to `queued`, or to `expired` when it is past its expiry. The shared store moves such entries one at a time: one whose device already has an identical entry queued stays `dispatched` until that entry has left the queue, and holds back no other entry. A maintenance step that fails is logged and runs again on the next cycle.

Ending a queue entry, storing the job's outcome and advancing the run are separate writes. The sweep repairs a store failure between them, from the ended entry that the queue still holds and from the run and job records; in cluster mode, where every node reads the queue from the shared database, it repairs a node's stop between them in the same way:

- **The outcome was not stored.** A script job still `pending` past the queue's maximum age whose own marked entry is `completed`, `failed` or `cancelled` is closed (`closeLostOutcome` in `features/controller/run/lost_outcome.go`) once the node has seen the entry ended for 10 minutes. A job that already carries a result code (`refused`, `rejected`, `not_delivered`, `locked_run_unsupported`) ends `failed` with that code, also when its entry is `expired`; any other ends `no_result` with the stored detail "its queue entry ended, the controller holds no result" (`run.ScriptOutcomeLostDetail`). The job stays open while the queue holds an active entry of the same job (the retry of an idempotent run) and while the queue cannot be read.
- **The start stopped midway.** A start creates each job and then queues it, and moves the run from `pending` to `running` once every device is queued. A script job that has no queue entry past the queue's maximum age while its run is still `pending` is closed (`closeInterruptedStart`): `no_result` with the stored detail "starting its run did not finish, the controller holds no result" (`run.ScriptStartInterruptedDetail`), or, when it already carries `deduplicated`, `cancelled` with that code. A job without a queue entry whose run is in any other state, or cannot be read, stays open.
- **The run was not advanced.** `run.Manager.FinishRuns` recomputes every run, of every kind, that is `running` although all its jobs have ended, and one with no open job that is still `pending` an hour after it was created (a start that stopped midway; it ends `failed` when it has fewer jobs than devices). The recompute writes the run's status only while the run is open (`FinishRun`), so it never overwrites a cancel.

**When a device is free for its next command.** The dispatcher has one command in flight per device. The lock on the device is in the memory of the node that sent the command, and names the execution that holds it. The device is free again when the steward reports, and also when that execution ends before the steward has reported:

- **On the node that holds the lock**, a cancel of the run (`run.Manager.CancelRun`) and the close of an expired job release the lock at once (`Dispatcher.ReleaseDeviceForCancelledExecution`; start-up gives the run manager the dispatcher as its `DeviceLockReleaser`).
- **On any other node**, the cancel, the close or a result the steward reports there (it moved to that node while its command ran) ends the entry in the shared execution queue. On each poll (30 seconds by default), before it sends anything, the dispatcher of the node that holds the lock reads the queue entry of each execution that holds a lock, and releases the lock when the entry is no longer queued or dispatched (`releaseEndedLocks`). An entry that cannot be read keeps its lock. So does one whose end could not be written because the queue store failed, for a reported result as for the close of an expired job; that lock ends with its lifetime, unless the queue entry expires first (next item). A cancel that cannot write the end returns an error and leaves the run open, so it can be repeated.
- **When the queue entry expires.** Queue maintenance can move the entry of an execution that was sent to `expired`, once it is past its expiry and past the dispatch timeout (see above). The same check on the next poll of the node that holds the lock then releases it, on one node and in a cluster, also while the script may still run.

So the device's next queued command is sent within one poll interval, whichever node served the cancel or closed the job. Every one of these paths also ends the execution's relay grant, and releases a lock only for the execution it names: a late cancel of an older execution leaves the lock of a newer one. When none applies, for example because the steward never reports and its run stays open, the lock ends with its lifetime. A command that was still being prepared when its execution lost the lock is not sent. Releasing the lock does not stop a script that already runs on the endpoint.

A job that has ended keeps its outcome: a cancel of the run (`UpdateJobStatus`) changes only jobs that are still open. When the retry of an idempotent script cannot be queued, for example because another run's identical execution is waiting, the reported failure is the job's outcome.

**Saved (library) scripts (Issue #5422).** A saved script is a signed entry in the tenant's script library, and a library run works end to end:

- **Stored per tenant.** The script library is a `TenantScriptRepository` (`features/modules/stdlib/script`) that returns one repository per tenant, so a script stored for tenant A is never found when resolving for tenant B. Controller startup gives it to the execution queue and to the API server, which also gets the privilege store. `GET /api/v1/scripts`, `GET /api/v1/scripts/{id}` and `PUT /api/v1/scripts/{id}/privilege` act on the caller's tenant library; `PUT /api/v1/scripts/{id}/privilege` takes only `param_platform_bindings`. The permission list of a script version is read and set with `GET` and `PUT /api/v1/scripts/{id}/versions/{version}/permissions` (see [Script version permissions](#script-version-permissions)).
- **One way in (Epic #6900).** A library script is put on the execution queue only for a step of a workflow run: the workflow script step (`features/workflow/nodes`) holds the step capability (`script.NewStepCapability`) and queues through `ExecutionQueue.QueueStepExecution`, directly or through the run it starts (`run.StartScriptStep`). `ExecutionQueue.QueueExecution` refuses an entry that names a library script with `ErrLibraryScriptNeedsStep`, except the dispatcher's retry copy of an entry the queue holds (`RetryCopy`, idempotent retry); it queues inline commands and steward actions, which keep their own routes. `StartScriptStep` refuses a step without the capability or a workflow execution with the same error. An architecture test (`TestOneWayIn_*` in `features/modules/stdlib/script`) fails when any other non-test code calls these entries. There is no direct, grant or retry route that starts a library script.
- **The version is fixed when the run is queued.** A workflow script step that names a `script_id` reads the library once, when it queues: the version it names, or, for a step that names none, the latest version at that moment. `cfg steward run-script` requires `--version` and, like the web script run panel, runs that version through its one-step workflow at the exact workflow version, so a version published between the operator's choice and the run never runs in its place. An unknown script or version refuses the step with nothing created. Every queued execution is pinned to that version and to its approval hash with `WithPinStepScope` (plain, published or grant-started step), which also pins the workflow version whose list governs the run, or none when the run names no stored version. `WithPin` and `WithPinScriptScope` (a person's direct run and a grant's script run before Epic #6900) have no caller left; an entry stored with their scope keys is still read. Every delivery sends exactly that version. When the stored version differs from the one that was read (its recomputed approval hash no longer matches) or is no longer in the library, preparation fails with `ErrPinMismatch`; when it cannot be read for another reason, preparation fails with the read error. In every case nothing is sent to the steward. The dispatcher ends the execution only for a failure that cannot clear by itself (`script.PrepareFailure`): a pinned version that is missing, changed or damaged in the library (`ErrPinMismatch`), a permission list record (or the queue entry's own scope keys) that its relay scope is decided from and that is damaged (`ErrAPIScopeRecordDamaged`), or, for an entry queued without API access by an earlier controller version, a script version that needs API permissions. It removes the queue entry first, so it is not re-queued, and only then ends the job as `failed` with result code `not_delivered`, exit code 1 and a fixed reason text as stderr (the error text itself is never recorded), and frees the device slot; if the entry cannot be removed the job is left untouched and the next cycle tries again. Any other prepare failure, such as a failed library read, privilege lookup or permission list read (`ErrAPIScopeUnavailable`), is left for the next cycle: the dispatcher logs it, frees the slot and leaves the entry for background maintenance to re-queue. The retry of an idempotent run follows an attempt that ran on the device, so when the retry can no longer be prepared its job ends `failed` without that result code and with a text that says an earlier attempt ran. A job that is already terminal, such as one of a cancelled run, is not changed. A guard failure is cancelled by the queue as before, and an unpinned entry whose preparation fails is left in the queue as before. The de-duplication key of a pinned execution includes the pin (owner tenant, version and approval hash), so runs of the same script, device and parameters that are pinned to different versions are separate executions; the key of an unpinned library script is unchanged. An entry queued by the previous controller version keeps its old key, so one identical run queued after the upgrade is not de-duplicated against it. A version published after the run was queued never reaches a device of that run, and the retry of an idempotent run keeps the pin of the execution it retries. An entry queued by a controller version that did not pin carries no pin and resolves its version when it is prepared.
- **A duplicate run ends at once.** When `run.StartScriptStep` queues a device whose queue already holds the same execution not yet sent (same script, device, parameters and pin, and no person's run signature on either entry: the queue returns `ErrDuplicateExecution`), nothing is queued for the new run's job: the job ends `cancelled` with result code `deduplicated` (`run.ResultCodeDeduplicated`, assigned only by the controller) and a completion time, and its `result_detail` reads `not run: the same script run was already queued for this device`. The queue keeps the first run's entry, and the second job does not follow that entry's result. A rollback of the new run never cancels the first run's entry. Once the run is `running` it is recomputed, so a run whose jobs are all cancelled ends `cancelled` (0 completed, 0 failed); a run with any completed or failed job ends `completed` or `failed`. A library script entry that carries a person's run signature is never a duplicate: `QueuedExecution.dedupKey` folds the signature's nonce into the key, so a signed run is queued beside an identical queued run, signed or unsigned (an expired or unsigned earlier entry cannot then hold back the signed one a locked steward needs), and each such entry that is delivered runs, on a locked or an unlocked steward. A retry copy carries no signature (`RetryCopy` drops it), so it is keyed, and de-duplicated, like an unsigned entry. Every person's run now of a library script is signed, so de-duplication applies to the runs that carry no signature: schedule and event fires, grants and an API key's run now.
- **An expired entry ends its job.** A library script job whose queue entry expires ends `no_result` or `expired` exactly as an inline command job does (see the expiry paragraph under "Operator-signed execution of inline commands" above).
- **The run records the pinned version.** The run record keeps `script_version`, `script_hash` (the library's content hash of that version) and `script_version_requested` (the version the workflow step names, which equals the pinned version; empty on a run created before the field existed or by a removed route whose caller named none). Each job record keeps `script_version` and `script_hash`. A delivery for a job sends the pinned version or nothing, so for a job that ran these are what its steward received. `GET /api/v1/runs/{run_id}` and `GET /api/v1/runs/{run_id}/jobs` return them.
- **Permission list; no API key.** A script run is never issued an API key, and the prepared execution's environment carries no `CFGMS_API_KEY`. A workflow definition with a script step whose `config` sets `generate_api_key` or `api_key_ttl`, with any value, is refused when it is saved (create and update answer `400`), and such a step is refused when it runs, before anything is queued. Both use one rule, `ErrScriptAPIKeyRemoved` in `features/workflow`, and its message names the steward relay (`CFGMS_API_SOCKET`). A run reaches the API only through the steward relay, and its relay scope is decided from the permission lists of the exact versions it pins by one function, `api.Server.ContentAPIScope` (see Script version permissions below). The queue asks it at every dispatch (`script.APIScopeLookup`, registered by `SetRunManager` and by the server wiring), and the dispatcher creates the relay grant with that scope and names it in the command (`required_api_scope`), so the steward starts its relay only for a non-empty scope. A list narrowed after a run was queued reaches the run at its next dispatch; an entry stored by an earlier controller that is not a workflow step holds at most the script basic set (`WithPin`: the stored `required_api_scope`, narrowed at dispatch to the basic set), and an unpinned one gets no scope: a `required_api_scope` in its Metadata is never a grant scope. A list that cannot be read leaves the entry queued; a damaged list record ends it as `not_delivered`. A version with an empty scope gets no relay grant, and a list that cannot be read refuses a person's library run with `503` before anything is created. An entry pinned without API access (`WithPinNoAPIAccess`, and every entry an earlier controller version queued for a published workflow step or a grant run) runs with no relay, and is refused with `ErrAPIScopeNotGrantable` when the pinned version's effective list holds a permission beyond the basic set. The reverse holds during a mixed-version window (a cluster upgrade or a rollback): a previous-version node reads an entry pinned with `WithPinScriptScope` or `WithPinStepScope` as one without API access, so when it dispatches a grant run or a workflow script step whose script version's list holds a permission beyond the basic set, it ends the job `not_delivered`; one whose list holds none runs without a relay.
- **Identity and signature travel with the run.** When the dispatcher prepares a library run (`ScriptRef` set), the queue reads the pinned version's content and stored signature from the library of the tenant the pin names, and `dispatcher.BuildScriptCommandParams` adds `script_id`, `signature_algorithm`, `signature_value` and `signature_public_key` to the `execute_script` command. The steward verifies the signature over the script content and shell against its `TrustedKeys` and refuses the run on a missing, untrusted or mismatched signature. An inline run carries none of these four params.
- **No tenant, no run.** A library run resolves its tenant from the dispatch argument, else from `Metadata["tenant_id"]` (set by run synthesis and by the workflow script step from its authenticated tenant). With neither, the run fails with an error. A REST call whose principal has no tenant is refused with `400 TENANT_REQUIRED`. Neither path falls back to a global or root library.

#### Execution Queue Entries at Rest

In cluster mode the execution queue is the shared database store (Issue #4528).
Every entry the controller writes to a durable queue store passes through one
adapter, `run.NewSharedQueueStore` (`features/controller/run`), which encrypts it
before the store and opens it after (Issue #7273). An upgrade has rules of its own
(below).

- **What is encrypted.** The whole entry: parameters, environment, metadata
  (operator envelopes, the text of an inline command, run linkage) and the action
  spec of a steward action, with AES-256-GCM under a fresh random nonce. The
  payload is a JSON envelope (`cfgms_sealed_queue_entry`: version, key identifier,
  nonce, ciphertext). It is bound to the entry's execution ID and device ID and is
  refused when the row's expiry differs from the encrypted one, so a payload copied
  to another row does not open.
- **The de-duplication value is keyed.** `param_hash` is an HMAC-SHA256 of the
  queue's de-duplication key (`QueuedExecution.dedupKey`). Identical executions
  have the same value on every node; without the controller secret it cannot be
  computed.
- **One key for the cluster.** Both keys are derived with HKDF-SHA256 from one
  32-byte controller secret in the controller's secrets provider (tenant
  `system/execution-queue`, name `sealing-key`). The first node that has
  something to encrypt creates it with a create-if-absent compare-and-swap, and every
  node uses the stored value. Reading never creates one. There is no key rotation: a
  node keeps the key it loaded, reads the provider again when it meets an entry encrypted under another key, and entries
  whose secret was deleted cannot be opened again.
- **Failure.** While the secrets provider cannot supply the key, a node returns an
  error for a new entry and stores nothing, and it does not claim the entries of a
  device that has an encrypted one. An entry that cannot be opened is skipped and
  logged once by execution ID and cause; it does not hold back the others. The
  listing over all devices, from which each dispatch cycle starts, leaves out the
  entries that need the missing key, and the node logs when that starts and ends. The
  result of an execution is recorded from its own queue entry, so another entry of the
  device does not matter; when that entry itself is encrypted and the node has no key,
  the node logs an error and the run is not updated. No error or log line holds a
  parameter value.

**Upgrade.** Schema version 2 reads encrypted entries and still writes the older
format; version 3 writes encrypted ones. Both use the same table, so while the two
run side by side each can send, acknowledge, cancel and de-duplicate what the other
stored. No operator action or setting is involved:

1. A version 3 node stores encrypted entries only while the database floor
   (`min_node_version`) is 2 or higher. The floor is raised when no older node is
   seen in the node registry or passed the version gate in the last 90 seconds, and
   from then on an older node that starts is refused. In an upgrade from version 2
   the first version 3 node raises the floor when it starts.
2. In an upgrade that skipped version 2, older nodes that cannot read encrypted
   entries are still live. Until they are gone, version 3 nodes store the older
   format, which every node reads. They try the floor again on every maintenance
   cycle (every 5 minutes), and change over without a restart. Stop an older node
   rather than cut it off from the database: one that runs on without reaching the
   registry for 90 seconds is no longer seen.
3. From then on each maintenance cycle encrypts the older-format entries that are
   left, finished ones included, in place, for at most a minute per cycle. The first
   cycle of a node runs 5 minutes after its start. A cycle
   that leaves none is followed by an hour without a search, so an entry a version 2
   node wrote last is encrypted by the first cycle after that hour. A queued entry whose
   execution is also queued in encrypted form is encrypted once it is no longer
   queued.

Entries in the older format are still accepted on read, because a node of the
previous version may write them; the steward verifies operator signatures itself. The
conversion changes the live table. Backups and write-ahead log archives keep the format
they were taken in.

#### Command Text in the Run Store

The run record of an inline command keeps the command text (`inline_content`), which
is part of the payload of the execution. `run.sealedRunStore`
(`features/controller/run`) encrypts the text before the store it wraps and opens it
after (Issue #7273). `GET /runs/{id}` and the run list return the text as before.

- **Encryption.** AES-256-GCM with its own key, derived from the same controller
  secret as the queue's keys. The stored form is a JSON envelope
  (`cfgms_sealed_run_text`), bound to the run ID and the tenant, so a text copied to
  another run does not open.
- **Failure.** While the secrets provider cannot supply the key, an inline command is
  refused with an error and no run is stored. A text that does not open is shown as it
  is stored and logged once by run ID (once per call when the key is missing); the run,
  its jobs and its results stay readable.
- **Single node.** The SQLite run store writes encrypted texts. After an upgrade the
  controller converts the texts in the older form in the background, those of finished
  runs included, and looks again every hour, or after 5 minutes when a pass failed. A
  controller of an older version that is started on the database again shows the stored
  envelope instead of the text.
- **Compaction (single node).** SQLite keeps replaced bytes in unused parts of the file,
  so after a replacement the controller compacts the database file (`VACUUM`) and empties
  the write-ahead log. It does this by itself, but not without enough disk space and not
  for a file that it cannot copy in 4 minutes: until that changes, the replaced bytes stay
  in the file, and the log and the audit trail say so.
  - *When.* A row in `script_run_text_erase` records that a compaction is due. It is
    removed once the file is compacted and the log is empty, so a restarted controller
    finishes the work. The run store looks at the row every 5 minutes. An existing
    database also gets the row once, when this version first opens it. A file of at most
    64 MiB is compacted when the run store sees the row. A larger one is not compacted in
    the first 10 minutes after the controller started, and then at most once in 24 hours
    while it runs.
  - *Requests to the API.* A request that can write to the file does not meet the locks
    that the compaction and the emptying of the log take. These are the requests with a
    method that changes something, the poll with which a steward claims its approved
    registration, and the authenticated requests in a session (web UI, `cfg login`),
    because the check of a session writes. The compaction starts once the changes and
    session checks in progress are over, for which it waits up to 10 seconds. During that
    wait, and from then on until the log is empty or given up, a new request of these kinds
    waits for up to 5 seconds and is then refused with `503`, the code `CHANGES_PAUSED` and
    `Retry-After`; nothing of it is carried out later, and the session stays as it was. That
    includes a logout and the revocation of a session, a key or an account: they have to be
    sent again. When the changes in progress are not over after the 10 seconds, the
    compaction is put off for 5 minutes. When one of them has already been in progress for 5
    seconds, as the start of a large workflow fan-out can be, it is put off at once and
    nothing is refused. Other reads, such as those with an API key, the health and
    readiness checks and the pages of the web UI go on.
  - *Other writes.* Reading the file goes on. Writes that do not come through the API, such
    as the results of runs, wait for up to 10 minutes and are then stored. One that is
    given a deadline fails at that deadline, except in the run store and the batch job
    store, which take none. Every other use of the workflow triggers, reading and firing
    them included, waits behind a trigger change that waits. The workflow engine tries to
    store the last state of a run again for 15 minutes, or until the controller stops. The
    audit trail is not in this file and does not wait.
  - *Time limit.* A compaction that is still copying after 4 minutes, or when the
    controller stops, ends and changes nothing. The last step, writing the copy back,
    cannot be interrupted: the controller stops after it. A file that cannot be copied
    in 4 minutes is not compacted.
  - *Disk space.* The copy is made in SQLite's directory for temporary files (on Linux
    and macOS `SQLITE_TMPDIR`, `TMPDIR`, `/var/tmp`, `/usr/tmp`, `/tmp` or the working
    directory, the first one that is writable) and written back through the write-ahead
    log beside the database. Each place needs the size of the database plus 10 percent, twice that when both are
    on one file system (on Windows: under one drive letter). With less, the compaction is
    not started. File systems that share their free space, such as two subvolumes, count as
    two.
  - *After a failure.* A file of at most 64 MiB is tried again after 5 minutes, a larger
    one after 24 hours, or 10 minutes after a restart; when a change was in progress, any
    file after 5 minutes. If only the log could not be emptied, that alone is repeated
    after 5 minutes, with the same pause of the requests to the API.
  - *Log and audit trail.* The log has the start and the end with the duration and the
    sizes before and after, and a warning with the cause for a failure; for too little
    space it names the free and the needed MiB. A compaction that ends because the
    controller stops is logged as information. The audit trail has, in the system tenant,
    `database_compaction_started` (`size_before_bytes`), `database_compaction_finished`
    (also `size_after_bytes` and `duration_ms`) and `database_compaction_failed`
    (`size_before_bytes`, `duration_ms` and `reason`: `disk_space`, `changes_in_progress`,
    `time_limit`, `controller_stopped` or `error`). That the log could not be emptied is
    in the log only.
- **Cluster.** The shared run store follows the same rule as the queue: schema version
  2 reads encrypted texts and version 3 writes them, only while the database floor
  (`min_node_version`) is 2 or higher. Beside an older node, which would show the
  envelope, a version 3 node writes the older form. It tries the floor again every 5
  minutes in the background, and then converts the texts in the older form, those of
  finished runs included; after that it looks every hour. No operator action or restart
  is involved.

#### Pending Signature Records

In `ClusterMode` the pending record of an operator-payload signature waits in the shared
`NonceStore` between `begin` and `finish`, for at most the lifetime of the ceremony. It
follows the at-rest rule of the queue (Issue #7273): `run.NewSealedNonceStore`
(`features/controller/run`) encrypts the whole record before the store it wraps and opens
it after. The records of a presence ceremony and its token, which name a request, are
encrypted the same way (`api.SealedNonceKeyPrefixes`). Outside `ClusterMode` these records
are in memory only.

- **Encryption.** AES-256-GCM with its own key, derived from the same controller secret as
  the queue's keys. The stored form is a JSON envelope (`cfgms_sealed_nonce`), bound to the
  key the record is stored under, so a record copied to another key does not open.
- **Failure.** While the secrets provider cannot supply the key, `begin` is refused with
  `503` and nothing is stored, and `finish` is refused with `503` and leaves the record. A
  record that does not open, also because its key was deleted or replaced, is consumed,
  refused as an unknown ceremony and logged without its content; the person begins again.
- **Upgrade.** Every node reads both forms. A node asks the node registry at each write
  and stores the older form while a node below schema version 6 is live, so a ceremony can
  begin on either version and finish on the other. A node counts as live when the registry
  or the version gate saw it in the last 90 seconds; an older node that was not seen
  refuses an encrypted record, and the person begins again. No operator action or setting is
  involved, no floor is raised, and a node of the previous version can be started again.
- **Removal.** Expired records of the nonce store are removed in the background, whatever
  their form and whichever version stored them: when the controller starts, then every 5
  minutes. A record stays for 5 minutes after it expired, because each node sets and
  compares the expiry with its own clock.

#### Trigger Configuration at Rest

The configuration of a trigger (`config_payload`) includes the values the trigger
passes to its runs. `run.NewSealedTriggerStore` (`features/controller/run`) wraps the
trigger store of the trigger manager: it encrypts the configuration on every write and
opens it when the trigger is read (Issue #7273). The API returns the trigger as any
other.

- **Form.** The whole configuration, AES-256-GCM with its own key, derived from the same
  controller secret as the queue's keys. The stored form is a JSON envelope
  (`cfgms_sealed_trigger_config`), bound to the trigger ID, so a configuration copied to
  another trigger does not open. Nor does one whose record was moved to another tenant.
  The columns of the record (name, type, status, workflow name, webhook path, credential
  references) are not part of the envelope and not bound to it.
- **Failure.** A trigger whose encrypted configuration does not open, or whose key the
  secrets provider cannot supply, does not fire on that node and is not written by it: the
  node treats it as a record it cannot decode. A configuration that does not open is
  logged once until it opens again; a missing key is logged for the node, when it starts
  and when it ends. A node that has not loaded such a trigger refuses to delete it, with an
  error; a node that loaded it before its configuration stopped opening deletes it. A
  revocation of an owner's triggers reports it as `unreadable` and is incomplete.
  While the secrets provider cannot supply the key, no write of a trigger is stored, also
  beside an older node and for a trigger still in the older form: creating, changing,
  disabling and claiming return an error, and a revocation reports `failed`. A trigger in
  the older form still fires then. Repeat the change once the key is available.
- **Upgrade.** After an upgrade the controller converts the configurations in the older
  form in the background, those of inactive and stopped triggers included. It replaces a
  configuration only while it is still the one it read, and changes nothing else of the
  record, `updated_at` included. It looks again every hour, or after 5 minutes when a
  pass failed or is not allowed yet. A damaged configuration, or one that names another
  tenant than its record, is encrypted too; it does not open then, the trigger does not
  fire, and the log names it. The controller does not store such a configuration itself.
  One of another tenant opens again when the tenant of the record is corrected in the
  database and the controller is restarted. The conversion ends before the storage manager closes.
- **Single node.** The SQLite store writes the encrypted form at once. Replacing or
  deleting a configuration in the older form, by the conversion or by any other write,
  sets the row in `script_run_text_erase`, and the controller compacts the database file
  as described for the [command text](#command-text-in-the-run-store). It sees the row
  within 5 minutes. A replacement during the compaction makes it due again.
- **Cluster.** Schema version 4 reads the encrypted form and version 5 writes it, only
  while the database floor (`min_node_version`) is 4 or higher. Beside an older node a
  version 5 node writes the older form and converts nothing; it tries the floor again
  every 5 minutes, without an operator action or a restart. A version 4 node writes the
  older form; a later pass encrypts what it wrote.

#### Steward Actions in the Execution Queue

A steward action (verb, target kind, target name, parameters) travels the same
shared queue as a script run (Issue #4528), as a run and queue entry of kind
`steward_action` (Issue #4625):

- **Record.** The run (`script_runs.kind`, and in `action_json` the verb and the
  identity of its target, which is not encrypted) and each device's job
  (`script_run_jobs.result_code`, `dispatched_at`) are kept in the run store — the
  shared database in cluster mode, SQLite on a single node. The controller-local
  SQLite store uses those table names; the cluster-shared Postgres store uses
  `cfgms_script_runs` and `cfgms_script_run_jobs`. Runs that predate the
  field read back as `script`. The queue entry carries `Kind`, the action spec and,
  in its `Metadata`, the operator envelope exactly as the operator signed it: the
  X.509 (`signature_*`) or WebAuthn (`webauthn_*`, including the manifest)
  credential, `nonce`, `expires_at` and `targets`. The envelope is stored once, at
  enqueue, so whichever node dispatches the entry sends the same bytes; the
  controller signs only the outer command and never re-signs or strips the envelope.
- **Delivery stays on the node holding the session.** Every node sees every entry;
  only the node whose control-plane connection holds the steward dispatches it
  (`IsLocallyConnected`), as for scripts. A non-owning node leaves the entry queued,
  so an action accepted on node A is delivered by node B. The dispatcher branches
  before script preparation: no script is resolved, no relay grant is created, and
  the command is `steward_action`, signed with the controller's command signer and
  the current fencing term. An entry without a complete operator credential is never
  sent; its job ends `failed`.
- **At most one send.** Before sending, the dispatcher moves the job
  `pending → dispatched` with a compare-and-set in the run store. A job that the
  expiry sweep already closed is not sent, and a job already dispatched is not sent
  a second time.
- **Completion records on any node.** The steward answers with `EventScriptCompleted`
  whose `Details["result_code"]` is one of `ok`, `self_protect`, `process_changed`,
  `unsupported`, `failed` (plus the steward's `not_found` and `permission_denied`);
  anything else is recorded as `failed`. The node that receives the event links it
  to the run through the shared queue entry and records the job's status
  (`completed` for `ok`, `failed` otherwise) and `ResultCode` in the shared store,
  so the node that accepted the request reads the result.
- **Nothing disappears.** An action entry expires after 2 minutes
  (`StewardActionTTL`) — a safety property, so a stale "stop service" cannot fire
  when a steward reconnects later — and carries a 60 second timeout
  (`StewardActionTimeout`), which is also the lifetime of its per-device slot. The
  poll-loop sweep on every node closes what will never report:
  a job still `pending` past its TTL ends `expired` (result code `expired`,
  "expired, not run"); a job `dispatched` but unreported past the timeout ends
  `no_result` ("sent, no result reported" — the action may have run). Each
  transition is a compare-and-set (`ExpireJobIfStatus`), so only the one node whose
  update changed the row cancels the queue entry, advances the run and passes the
  job to the audit sink (`ActionAuditSink.RecordActionExpired`); a node that loses
  the race writes and audits nothing. In the controller the sink is
  `dispatcher.AuditManagerSink`, which writes a `steward_action_expired` or
  `steward_action_no_result` entry to the durable audit log, attributed to the
  operator who issued the action. An expired or `no_result` job counts as failed
  when the run's status is computed.

#### Cluster Command Delivery — Routing Table + Internal RPC + Outbox (ADR-031 Decision 3, Issue #3764)

A cluster deployment is any-node: the controller node that decides to dispatch a
command to a steward is not necessarily the node holding that steward's live
control-plane connection. Two primitives compose to make dispatch safe regardless
of which node that is:

- **Shared steward-routing table** (`pkg/storage/interfaces/business.RoutingStore`,
  `business.RoutingStaleAfter` = 90s). Every node records, on each steward connect,
  which node currently holds that steward's connection
  (`RecordConnection(ctx, stewardID, nodeID)`), refreshed by the same connect event
  that populates the node-local registry — there is no polling loop. A record older
  than the staleness window is not trusted and is treated as absent.
- **Internal controller-to-controller delivery RPC**
  (`pkg/controlplane/internaldelivery`, `cfgms.clusterdelivery.DeliveryService`) —
  the one inter-node RPC service this deployment shape has. mTLS-secured on a
  dedicated internal listener (`InternalDeliveryListenAddr`), sharing the same
  mTLS trust material as the internal admin listener but its own port —
  gRPC needs to own its listener's connections directly, so it cannot share
  the internal HTTP listener. Node A calls `DeliverCommand` on node B to ask B to
  deliver locally; B returns a normal `DeliverCommandResponse` with
  `not_connected = true` if the steward is not connected there at that instant —
  never a gRPC error — since "not here right now" is an expected outcome the
  caller falls back on, not a failure. The same service carries
  `ReportCommandEvent`: a node that receives a steward's command-completed or
  command-failed event for a command it did not deliver (the steward reconnected
  to it after another node delivered the command) reports the event to its
  peers, so the node that delivered the command records the completion in the
  [command signals](../operations/service-level-signals.md#limits). The call
  feeds only that recording; it delivers nothing and is not passed on by the
  node that receives it. The third call, `RunLiveQuery`, runs one
  [live query](modules/osquery.md#a-query-in-a-cluster) on a steward whose query
  stream the receiving node holds.

  Each call is made with a client certificate that the calling node makes for
  itself at start. Its CommonName is the cluster node ID and it carries the cluster
  node marker (`cert.SetClusterNodeMarker`, OID `1.3.6.1.4.1.99999.1.5`), which no
  other certificate gets. The key of the certificate is in memory only. The receiving
  node takes a call when the CommonName is the ID of a cluster node and the certificate
  is not one of a steward or an operator (admin, root scope, payload signing or bound to
  an account). `RunLiveQuery` and the operator origin of a forwarded command also need
  the marker, and the signing CA of the cluster as the direct issuer. A command without
  its operator origin is delivered as an automated one, so a locked-down steward does
  not get it. A node reads the cluster membership in at most 2 seconds; when it cannot,
  it knows itself only and refuses the other nodes until a read works.

`pkg/controlplane/internaldelivery.ClusterAwareSender` wraps the node-local
`ControlPlaneProvider` (the grpc/memory `SendCommand`/`FanOutCommand`
implementations) with this composition: try local delivery first; on a
"not connected here" result (`controlplane/interfaces.ErrStewardNotConnected`),
look up the routing table, and if a peer node claims the steward, forward via the
internal delivery RPC. Any miss along that chain — no routing entry, the routing
table naming this node itself, an unreachable peer, or the peer's own
`not_connected` response — surfaces the *original* local error to the caller,
unchanged. The
dispatcher (`features/controller/dispatcher`) and command publisher
(`features/controller/commands.Publisher`) are both constructed against this
wrapped sender in cluster mode, so every existing dispatch call site becomes
cluster-safe without a call-site change.

This RPC is a fast path, not a substitute for the durable outbox (Issue #3757,
ADR-031 Decision 2): the outbox row is the guarantee underneath it. A command
that fails every fast-path attempt (no routing entry, peer unreachable, peer
itself lost the connection since its last routing-table refresh) stays `pending`
in `CommandStore` and is drained the moment the steward next connects to any
node — `features/controller/service.PendingDeliveryDrainHook`, wired as an
on-connect hook, calls `CommandStore.ListPendingDeliveries` keyed by the
mTLS-authenticated connecting steward's own identity (never a caller-supplied
ID) and republishes each pending row through the normal publish path.

The hook lists only the rows labelled with the steward's current tenant or one of
its ancestors. The ancestors come from the tenant hierarchy
(`TenantStore.GetTenantPath`), so a push an MSP labelled with its own tenant reaches
the steward of a client tenant. When the hierarchy cannot be read, nothing is listed
or sent and every row stays `pending` for the next connect. Only a config push
targets the stewards below its label. Any other row that carries an ancestor's label
was written before the steward was in its current tenant; it is not sent and stays
`pending`.

A pending config push row (a `sync_config` command whose payload carries a
`push_id`) is sent only after the API server decides that its push may still reach
the steward's current tenant (`PushDeliveryGate`, implemented by
`api.Server.PushDeliveryRefusal`). The push record states whether its caller was a
root caller subject to the crossing boundary (ADR-025) or exempt from it:

- An exempt caller's push, and any push to a steward of the root tenant, is sent.
- The push of a caller subject to the boundary is sent to a steward below root only
  while a crossing that admits that caller is active for the steward's tenant.
  Otherwise the row ends `rejected` with detail `push_crossing_not_active`.
- When the push record is missing or does not state its origin, the row of a steward
  below root ends `rejected` with detail `push_origin_unknown_push_again`.
- When the push record, the tenant hierarchy or the crossing cannot be read, nothing
  is sent and the row stays `pending` for the next connect.

A row that ended with either code is not sent at a later connect, even when a
crossing is given in the meantime: the configuration must be pushed again. Other command types, and `sync_config` rows with
no `push_id`, are not subject to this check.

A record-backed command is sent to the steward under its delivery record ID
(`Publisher.PublishCommandWithID` / `TriggerConfigSyncWithID`): the `command_id`
an operator sees in the API is the `Command.ID` the steward receives. A drained
re-send of a `pending` record reuses that same ID, so a steward that already
accepted it inside its replay window (`ErrCommandDuplicate`, 5 minutes) drops the
re-send instead of running the command a second time. A re-send after the window,
or after a steward restart, still runs. Send paths with no delivery record keep
generated IDs. `sync_config` is the exception, described next.

**A configuration sync is settled by the steward, not by the send.** A send into a
connection that went silent without a close succeeds locally until the QUIC idle
timeout ends the connection, so for a `sync_config` row a successful send proves
nothing. The row stays `pending` with detail `sent_awaiting_steward`
(`service.MarkSent`), and the steward's events for the command decide
(`service.ConfirmConfigSync`, called for every completion and failure event; only the
steward that owns the row can settle it):

| Steward event | Row |
|---|---|
| `command_completed`: it fetched its configuration and ran it, or was told that it has none | `acknowledged`, which is final |
| `command_failed`: it could not fetch, verify or read it | stays `pending`, detail `steward_reported_failure` |
| none, or only `command_received` | stays `pending` |

`acknowledged` does not say that every resource converged. A resource that failed is
reported in the steward's configuration status, and the steward tries it again on each
convergence tick because it holds the configuration.

A row that is still `pending` when the steward connects again is sent again. The
repeat carries a new command ID, the row ID plus `~` and eight hex digits
(`service.RepeatCommandID`, mapped back by `service.DeliveryRowID`): under the same ID
the steward's replay window would refuse a repeat of a sync whose fetch was lost in the
same cut. A repeat can therefore run a sync a second time, which is harmless: the
command carries no configuration, the steward fetches its current one. All other
command types keep the rule that a successful send makes the row `delivered`.

One sync brings a steward up to date for all its open rows, so a connect sends one: the
newest row that is not a config push is sent, and the older ones get the detail
`covered_by_command:<command ID of the repeat>`. When the steward completes exactly that
command, they are acknowledged with it. The match is on the command ID and not on time,
because the clocks of controller nodes differ. Each config push row is still sent by
itself, because the crossing decision and the push's own status belong to that row. A
steward whose sync always fails therefore gets one repeat, plus one for each open push,
at each connect. A steward from before the "no configuration" answer reports a failure
when its last configuration was removed and is one such case.

While nodes of a cluster run different versions, a node from before this rule still
records its own sends as `delivered` and does not read the steward's report, so a sync it
sent into a silent connection is lost as before, and a row stays `pending` until the
steward connects to an upgraded node.

This covers every configuration change that records a delivery: a config upload or
delete, a launcher rollout, rollback or halt on a steward or a tenant, a config push, a
tag or role change, and the workflow steps `set_ha_role` and
`move_resource_to_cluster`. These have no delivery row: a git sync import and a
reboot-window change, which send no sync at all (the steward reads them at its next
configuration fetch); the save=deploy fan-out to the other stewards of the tenant,
which includes the other cluster members after `move_resource_to_cluster` changed the
cluster's document; and a batch job, which waits for each steward's completion itself.

**Steward rejection report (Issue #4569).** When a steward refuses an inbound
command on its receive path, it sends the controller a `types.Response` with
`Success=false`, `CommandID`, and a reason code in `Message` and
`Details["reason"]` (`Details["retryable"]` is a bool, true only for
`term_fenced`). The controller node holding the steward's stream receives it
through `ResponseSubscriber`; `features/controller/service.CommandRejectionRecorder`
(subscribed on the node-local control plane, not the cluster-aware sender)
checks that the record's `StewardID` equals the authenticated steward and writes
`DeliveryStatus` `rejected` with `DeliveryDetail` set to the reason code. The
outcome is visible through the command-record API, a Warn log line and a
per-reason counter (`RejectionCounts()`). Reason codes: `term_fenced`,
`unauthenticated`, `wrong_steward`, `stale_timestamp`, `duplicate_id`,
`params_too_large`, `invalid_command`. The recorder accepts only these codes and
writes `DeliveryDetail` from its own constants, never the wire string. Two rules:

- `duplicate_id` on a `pending` or `delivered` record means the steward already
  holds the ID, so the record becomes `delivered` (this is how a drained re-send
  of an already-accepted command resolves). A `sync_config` record is left
  unchanged: that the steward holds the command does not say that it applied the
  configuration.
- Any other code on a `pending` or `delivered` record makes it `rejected`.
  Records in any other state are left unchanged.

A `term_fenced` rejection is the one exception, and only when the report also
carries `retryable: true` (Issue #4866). Both the code and the flag are required,
because the flag comes from a steward that may be compromised. Such a command was
most likely stamped during a leadership change, so the recorder asks
`Publisher.RetryFenced` to re-send it — the refused command's ID, with type and params
from the delivery record — after `FenceRetryDelay` (default 2 seconds), with the term read again at
send time. A fence-rejected command never enters the steward's replay cache, so the
re-send is not a `duplicate_id`. Each delivery record gets at most `MaxFenceRetries` (3)
re-sends, whatever repeat ID a refusal names. A re-send the steward accepts leaves the record `delivered` with detail
`term_fenced: delivered on retry <n>` (a `sync_config` record stays `pending` until
the steward reports the outcome); a transport failure on a re-send returns the
record to `pending` for the on-connect drain. When all 3 re-sends are rejected, the
record ends `rejected` with detail `term_fenced`. The attempt count is held per
node in a TTL cache and is not persisted, so a controller restart or a stream that
moves nodes can restart the budget. Every other rejection code is not retried.

`rejected` and `acknowledged` are terminal: `UpdateDeliveryStatus` never moves a record
out of them and returns `ErrDeliveryStatusTerminal`, which also settles the race where
the steward's answer arrives before the sender's own write.
Commands with no delivery record (generated IDs) are counted, not recorded.

The job dispatcher sends `execute_script` under a generated ID with no delivery
record, and keeps that ID with the device slot the execution holds. A refusal of
such a command is handed to the dispatcher
(`CommandRejectionRecorder.SetUnrecordedRejectionHandler`,
`Dispatcher.HandleUnrecordedRejection`), except `duplicate_id` (the steward already
holds the command) and `term_fenced`, which keep the behaviour above. The
dispatcher matches the refusal only to the execution holding the slot of the
authenticated steward that refused, under that command ID. It then cancels the
queue entry, so the execution is never sent again, ends the job `failed` with
result code `rejected`, exit code 1 and the text `rejected by steward: <reason>`
(`run.Manager.RecordJobRejected`), ends the relay grant and frees the slot, which
starts the device's next queued execution without waiting for the lock TTL. If
the queue store fails to cancel the entry, only the relay grant is ended: the slot
is freed by the lock TTL, the entry is sent again under a new command ID, and that
refusal is handled the same way. A
refusal no handler claims (no matching execution, or one that arrives after a
controller restart, when the slot record is gone) is counted and logged at Warn
with the sanitized steward ID and reason.

On-connect hooks run as soon as the ControlChannel stream registers, which is
before the steward has subscribed its command handler: the steward opens the
stream first and builds its handler after. The steward-side control-plane
provider holds every command received before `SubscribeCommands` and delivers
them, in arrival order and ahead of anything received later, when the handler
subscribes (`pkg/controlplane/providers/internal/pendingcmd`, Issue #4678).
Before that, the drained deliveries and the signing-cert refresh push sent in
this window were silently discarded.

**Retired by this mechanism:** the `GetAllStewardsCluster`/`GetAllStewards` split
(`features/controller/service.ControllerService`) — the former had to stay
node-local because dispatching to a steward it didn't know about locally simply
failed, while the fleet-wide method was explicitly documented "NOT for
dispatch". `ControllerService.ListFleetStewards` is now the single fleet source
for every consumer, including dispatch: it asks durable storage on every call
(no polling, no populate-lag window; DNA kept from an earlier call is used only
while the store names the same latest record) and dispatch safety no
longer depends on which source produced the steward ID at all — it is a property
of `ClusterAwareSender`, not of the listing method.

#### Outbound Command: Transport Address Advertisement (#6254)

On every authenticated steward connect the controller sends one signed command of
type `advertise_transport_address` (`types.CommandAdvertiseTransportAddress`, proto
`COMMAND_TYPE_ADVERTISE_TRANSPORT_ADDRESS = 15`). Its single param,
`transport_address` (`types.ParamTransportAddress`), is the controller's configured
transport address as `host:port`: the value
`TransportConfig.ResolveAdvertisedAddress()` returns, which is also what registration
and re-admission return. A cluster that changes `transport.external_address` therefore
reaches already-connected stewards on their next connect.

- **Controller-originated and `LockdownDenied`.** Only the `TransportAddressHook`
  connect hook sends it, never an operator path. A locked-down steward refuses it; the
  hook treats that refusal (`ErrStewardLockedDown`) as expected, not as a failure.
  When the steward's lockdown status cannot be read the command is not sent and the
  hook returns `ErrStewardStatusUnavailable`, which the connect path logs.
- **Signed only.** The hook is registered only where a command signer is configured
  (a certificate manager exists).
- **Unresolvable address sends nothing.** When `listen_addr` is a wildcard bind
  (`0.0.0.0:4433`, `[::]:4433` or `:4433`) and neither `transport.external_address` nor
  `CFGMS_EXTERNAL_HOSTNAME` gives an address to dial, the hook logs a warning and sends
  no command. The controller start check refuses the same config.
- **Older stewards ignore it.** An unknown proto enum value maps to the zero command
  type, which no handler acts on.
- **Connect only.** A config change does not push the address to connected stewards.

#### Outbound Command Contract — Fencing Term (#3390, ADR-029 Decision 5)

*Fence rejections are retried (Issue #4866).* When a steward refuses a command on
its term fence and reports it retryable, the controller re-sends the same command
ID up to 3 times (`commands.MaxFenceRetries`), `FenceRetryDelay` (default 2 seconds)
apart, each time stamped with a freshly read term. If all 3 re-sends are rejected the
delivery record ends `rejected` with detail `term_fenced`. See the delivery
lifecycle section above.

The `Command` proto message carries a `term` field (field 8, `uint64`). Commands
published through `commands.Publisher` — `PublishCommand`,
`PublishCommandWithCallback`, and `PublishCommandWithSigner`
(`features/controller/commands/publisher.go`) — are stamped at publish time with the
current fencing term, read from the `TermSource` wired at construction
(`*ha.Manager`, whose `GetTerm()` is lease-backed — the shared database lease,
ADR-031 Decision 5 — rather than a Raft term). This is
the **controller-side half** of the command fencing scheme defined in ADR-029:

- **Wire-compatible additive field.** A steward that does not yet understand field
  8 silently ignores it — unknown proto3 fields are preserved and forwarded, not
  rejected. Older stewards continue to operate unchanged.
- **Zero means not stamped, not "no fencing".** A `term` of zero means the command
  was published either by a controller predating fencing, or by one of the emitters
  listed under "Unstamped command paths" below. The steward-side enforcement —
  rejecting commands whose term is lower than the highest seen — is added in story
  #3436. Until that story ships, the field is informational only.
- **The term is covered by the signature under signing-payload v2 (#5174).**
  `CommandSigningBytes` (`pkg/controlplane/types/messages.go`) is the version-1
  payload: `ID`, `Type`, `StewardID`, `TenantID`, `Timestamp` and `Params`, with
  `Term` deliberately omitted so stewards predating the fence kept verifying
  commands. A term under a v1 signature is transport-trusted only (mTLS, not the
  signature): a party between signer and steward could raise it to defeat the fence
  or set it to `MaxUint64` to wedge the steward's persisted high-water mark. Version 2
  (`CommandSigningBytesVersion` with `SigningPayloadV2`) signs every v1 field plus
  `Term` and an explicit `payload_version`. The controller signs a command over v2
  (#5285) unless the steward's current connection resolves to the floor profile
  (see Capability declaration), which it signs over v1 so a steward build that
  predates v2 (v0.10.5) verifies it:
  - *One signing path, one selection.* The publisher (including
    `PublishCommandWithSigner`, the rotating-cert `push_signing_cert` path), the
    script dispatcher and the relay handler all sign through
    `types.SignCommandForSteward`, which asks a `SigningVersionSource` for the
    steward's version and signs with `types.SignCommandVersion`. `types.SignCommand`
    is the v2 wrapper for callers with no connection. A v2 command sets
    `Command.signing_payload_version` (field 9) to 2; a v1 command leaves it unset,
    the pre-#5285 wire form, and still carries the stamped term, which the
    signature does not cover.
  - *The selection reads controller-held state only.* `commands.CapabilityResolver`
    answers from the live connection's capability state on the node that holds the
    connection, and from the durable capability record on any other node. A
    connection that declared a set listing v2 is v2; one that declared only v1, or
    settled at the floor, is v1; a steward with no record is v2. A connection that
    has not declared is waited on, at the point of signing, until
    `commands.DefaultCapabilityResolveWait` (3 s) after the connection started,
    measured from the connection start and not from the call, then resolved to the
    floor for that call only; a publish long after connect to a silent steward
    returns the floor at once. A pending connection never takes the previous
    connection's record. Neither a forged `signing_payload_version` on a command nor
    a capability-looking param influences the choice. No connect hook waits: the
    hooks that do not sign run first (`connectHookOrder`), so the wait delays no
    other hook. A re-send through `PublishCommandWithID` (fence retry, outbox drain)
    is signed again for the connection it goes out on.
  - *Verify.* `commands.Handler.HandleCommand` verifies against the version the
    command names. An absent version is v1 and never selects v2; an unknown version
    is refused. A v2 command whose `Term` was altered after signing fails with
    `ErrUnauthenticatedCommand`.
  - *Stamped v1 is always refused.* `HandleCommand` refuses every command that is
    signed over v1 and carries `Term > 0` with `ErrUnauthenticatedCommand`, from
    first start and before signature verification. No steward state is consulted,
    so a controller record that says a current steward supports only v1 does not
    make it accept one.
    A v1 command with `Term == 0` carries no unsigned term and follows the normal
    verification path.
  - The v1 payload remains supported until no supported steward release lacks v2.
- **Fence coverage is per-steward-determinable.** An operator can determine which
  stewards are capable of enforcing the fence without any new mechanism. The
  existing `GET /api/v1/stewards` endpoint (`handleListStewards`,
  `features/controller/api/handlers_stewards.go`) returns a `StewardInfo` per
  connected steward that includes the `version` field sourced from each steward's
  `steward.version` DNA attribute. A steward running the release that includes
  story #3436's enforcement is **capable** of enforcing the fence; full durability
  across restarts requires story #3437 as well. No capability flag or new field is
  introduced — binary version is the sufficient discriminant.

**Script dispatcher and relay handler stamp the term.** Both controller-side
emitters that build a `SignedCommand` outside `commands.Publisher` take the same
term source the publisher uses (`ha.CommandTermSource`, the manager's
`CommandTerm`): the script dispatcher stamps `execute_script` and the relay
handler stamps every `relay_response` (`RelayHandler.SetTermSource`). A steward
that has seen a stamped command refuses an unstamped one, so a `relay_response`
with term 0 would never reach the script waiting for it. Both are built in
`server.New` from the one signer, signing-version source and term source.

### Script version permissions

Each script version carries a permission list of existing RBAC permission ids (API actions and steward actions). The list is stored per version in the owner tenant's config store (`content-permissions-script`, one record per version, bound to the version's approval hash). Only `PUT /api/v1/scripts/{id}/versions/{version}/permissions` writes it (entry source `content-permissions`); library sync, share-down and import never do, and `pkg/gitsync` refuses a binding into a `content-permissions-` namespace. An entry with another source or a key that is not exactly the version's is not a list (the version is `received`, and a warning is logged); a route-written record that does not decode fails closed.

The effective list of a version is the person-set items, when a record exists and is bound to the version's current approval hash, together with the script basic set (`ScriptBasicSet`). Otherwise it is the basic set alone, and the version is `received`. The basic set holds no API permission today. A run's relay scope is decided by `api.Server.ContentAPIScope` from the versions it pins, when the run's command is dispatched:

- A workflow script step (any run: plain, published or started under an automation grant), the only way a library script runs (Epic #6900): (script version items ∩ workflow version items) ∪ the script basic set. The derived run-now workflow `script-run-<id>` has no list of its own: its step is served the script version items ∪ the script basic set. A received script version, a workflow version whose list nobody set, and a run that names no stored workflow version contribute only the basic set: the workflow version's list must carry the script's items.
- A queue entry that is not a workflow step (only an entry stored by a controller before the upgrade; no code queues one now) has no workflow version whose list was checked: the script basic set only. An unpinned entry gets no scope at all.

The relay serves exactly that scope. There is no never list for a run: each item on a list was added by a signed-in account, a person's or an agent's, that held it and gave a presence tap for that edit, so the relay does not refuse a listed item for an assurance floor or a tenant's presence override. An edit is checked for what it adds only, so a later editor may keep an item without holding it, and the account recorded as the last to set the list need not hold all of it. A list counts only for the content it was set on: when the content of the version differs, no item is approved, and an edit is checked for every item. The relay does not check the items against any account again. This includes permissions that create keys, grants or triggers (for example `api-key:create`): a run whose lists name one can create a credential or grant that outlives the run, bounded only by the checks of the route it calls. That follows the product rule that an editor may add any permission they hold to a list. An unknown permission id is still dropped, and anything not listed is `403`. An automation grant decides only what it may run and where; its runs hold their content's lists like any other run.

### Script API relay

A script a steward runs for a library run whose version has a non-empty permission list calls the cfg
API through the steward's relay (a unix socket or named pipe per execution, with the
`cfgms_api` / `Invoke-CfgApi` helper reaching the script through its environment; the
script text is never changed); no API key reaches the device. The steward sends each call as a `relay_request` event and waits for a
`relay_response` command.

- **Built and started with the transport.** `server.New` builds one
  `api.RelayHandler` when the controller has a transport and a run manager: it holds
  the run manager (the per-run grants), the full API router (so the injected relay
  principal passes `authenticationMiddleware`), the dispatcher's signer, signing-version
  source and term source, the API server as the run permission filter and the run origin checker. `Dispatcher.SetGrantManager` gets the same
  run manager, so the dispatcher creates a run's grant when it dispatches the run and
  ends it when the run completes. With no transport nothing is built or started.
- **Started after the dispatcher, on every start.** `startTransportServices` starts
  the relay handler after the dispatcher. `SubscribeEvents` only appends a handler
  and a control plane restart clears its handlers, so the handler subscribes again on
  every start of the transport services.
- **Served where the steward's stream is.** The `relay_request` event arrives on the
  node holding the steward's session, and that node routes the request through its
  own router and answers on its own control plane. In cluster mode the run manager is
  built on the shared script run store, so a grant written by the node that
  dispatched the run is read by the node holding the stream; a cluster without a
  shared run store logs a warning at start and a grant is then known only to the node
  that created it. Single-node uses the local SQLite run store.
- **Wire form.** The `body` of a request and of a response is `b64:<base64>`
  (`types.EncodeRelayBody` / `DecodeRelayBody`); a request body in any other form is
  answered 400. A `relay_response` whose params would exceed the steward's 64 KiB
  command params limit is answered as a 502 with a short body instead.
- **What a call may do.** The principal holds exactly the grant's scope (its known
  permission ids, `RunGrantablePermissions`): the run's content permission list,
  decided at dispatch. `requirePermission` lets a relay principal past the assurance
  floor and the presence check only for a permission on its own list; anything else
  is `403`. It is locked to the grant's tenant and ends with the grant.
- **A locked steward is served nothing.** As the last step before a call is routed the
  relay reads the steward's lockdown state fresh (`RelayHandler.lockdownRefusal`): a
  locked steward's call is answered `403` and the grant is ended for good; a state that
  cannot be read, or an unwired check, is `503` and the grant is kept. The `relay_response`
  carrying either answer is not operator-origin, so the lockdown gate does not send it to
  a locked steward. The dispatcher gives a command to a locked steward no API scope
  (`withholdAPIScope`), so it creates no grant for it. When the script's version declares
  API actions, the dispatcher records that command's ID on the run job before the send
  (`run.Manager.RecordJobAPIAccess`; a failed record, or a job that is not pending, means
  the command is not sent, and a command that is then not sent has its record undone).
  The job keeps only the IDs of the commands of its last two sends without API access, so
  a third such send drops the first. An attempt without API access that was not sent has
  its record undone (`run.Manager.RestoreJobAPIAccess`), but the undo does not restore the
  older of two commands the job kept before that attempt. A send with access records
  nothing.
  Before the device's result is recorded, the dispatcher matches the command that
  reported it against them (`run.Manager.SettleJobAPIAccess`): a `script_completed`
  result from a recorded command says `ran without cfg API access (steward locked)`
  (`run.JobNote`), and so does a `command_failed` result from a recorded command whose
  steward reports that the script started (`script_started`), for example a script that
  started and then failed on its timeout. A command the steward reports it could not run
  (for example no logged-in user, invalid parameters, a relay or process that could not
  start) never does, and a steward version that does not report `script_started` gives no
  note for a script that started and then failed. The script's author must handle a
  failed API call: on a locked steward every such call fails.
- **How long a grant lives.** The dispatcher creates the grant when it sends the
  run's `execute_script`, with one lifetime: the script's declared timeout, else the
  steward's default script timeout, never above 60 minutes
  (`script.EffectiveScriptTimeout`, also sent as `timeout_seconds`). It ends the grant
  when the steward reports the run done, when signing or sending the command fails,
  when the run is cancelled and when the dispatcher's lock sweep gives up on the run.
  An ended grant is never made live again by a later send of the same execution; the
  one exception is a grant ended because its own send failed, which the next send may
  renew, never beyond 60 minutes after the grant was first created, with the scope
  and tenant decided at that send. A send of the same execution while its grant is
  still live narrows the grant to the entries the newly decided scope also holds
  (it never widens it), and ends it when that scope is empty. A completion that
  names another execution does not free the device's dispatch slot. Grants are stored
  rows, so a controller restart keeps them.
- **When a run's access ends (Epic #6900).** A run's access ends when it reports done,
  when its timeout passes, when the send to the steward fails, when the relay finds the
  steward locked down (each as above), and on any revocation of its origin, also for a run that already fired.
  - *Origin.* Every run records its origin when it starts (`business.RunOrigin`): the
    person's account or the API key of a manual run or a run now (a key with
    no tenant of its own records the tenant its start admitted, its only reach), the
    trigger with its tenant, the owner it fired for, its set-up time (`AuthorizedAt`)
    and, for a run now by someone other than the owner, that person; or the
    automation grant with its tenant. Each records when the run started: the moment its start check began, so a revocation
    between the check and the engine start still ends it. A run now by a caller with no
    account or key record names a run-now person that is not known, so that run is never
    live. A workflow a script starts through the relay carries a copy of the origin of the
    run whose grant the relay serves (its start time included), so it is re-checked before
    every step and stops when that origin is revoked; a relay start with no known origin
    fails closed. The one start check applies the grant rule to such a start: when the
    run that asks acts under an automation grant (its origin is the grant, or a trigger
    bound to a grant, read fresh; a trigger that cannot be read refuses), the start is a
    grant start, so the grant must be usable, the run tenant in its reach and the version
    approved for automation there; a trigger's run now by such a run needs the same
    approval. A start by a run of a trigger under no grant stays a person start held to
    the rule of the trigger's run (`runStart.automatic`, set by `relayStart`): the version
    it names must carry a Publication that verifies now (one with none is refused
    `version_not_verified`, `409` `WORKFLOW_PUBLICATION_NOT_VERIFIED`; a script's
    one-step workflow passes `verifiedScriptRunVersion` instead, through
    `automaticPublicationRefusal`, after the execute route's own `409`
    `VERSION_NOT_PUBLISHED` for a script version no person published) and bind every
    workflow it calls in that Publication (`calls_other_workflows` otherwise), approved
    for automation or not. A start by a run
    of a person or an API key keeps the person rule alone. Limit: a grant origin names the grant, not the automation run, so a
    workflow started this way stops when the grant is revoked or expires, not when the
    automation run that started the script closes. The workflow
    run record, every queue entry the run queues (the reserved `run_origin` key) and
    every relay grant (the `origin` column) carry it. The engine stores the record's
    origin beside it in the execution payload and the approval checkpoint, never in an
    execution read (it can name a trigger's owner and the tenant holding a trigger or
    grant). The execution payload is written without the origin's run signature, which
    names the parameter values of the run (Issue #7273). The controller also removes that
    signature from the execution records that are already stored, finished ones included.
    It does this in the background: at start, then every hour, and 5 minutes after a pass
    that failed (see [Cleanup of Stored Executions](storage-architecture.md#cleanup-of-stored-executions)).
  - *Revoked.* The trigger is disabled, deleted, revoked with its owner's set-up
    (`owner_access_revoked`, below) or set up again (claimed, by its owner or anyone
    else, or its set-up updated, or deleted and created again under the same id:
    `AuthorizedAt` differs); its owner is deleted and cannot be shown not to have been
    root-bound (a trigger outside the root tenant, `deletedFireOwner`, below), or is a
    root-tenant owner whose ADR-025 crossing into the run tenant ended; the person who ran it now, or the person
    or key that started the run, is disabled, deleted, or no longer holds the permission
    in the run tenant; the grant is revoked or expires. A change to a trigger owner's
    access (disabled, a permission or role removed, a tenant lost) does not revoke the
    owner's runs (Epic #6490). A revocation is permanent for a
    run that started before it: the trigger (`LastDisabledAt`) and every account
    (`last_disabled_at`) record the time whenever they are made inactive and again when
    they are made active, and a run that started at or before that time is never live
    again. No run starts while either is inactive, so stamping the re-enable keeps every
    earlier run revoked whatever the clocks of the nodes involved, and even when a
    previous-release node erased the field on a write in between.
    Accepted edges: a permission removed and given back before any check of the run; a
    run tenant suspended and reactivated before any check; trigger saves are
    last-writer-wins, so a concurrent update can drop a newer `LastDisabledAt` (the
    re-enable stamp narrows that window); runs a previous-release node starts during a
    rolling upgrade record no origin, so upgraded nodes refuse their relay calls and
    do not check their steps.
  - *Checked.* `api.Server.RunOriginLive` decides it: the liveness part of the one
    start check (`originLiveness` and `mayTriggerIn`) plus those generations, read
    fresh from the durable stores on every call. It is asked on every relay call before
    the principal is built (not live: `403`, and the grant is ended for good; a store
    that cannot be read: `503`, the grant is kept); by the dispatcher before an entry is
    prepared and again right before it is sent, after its grant exists (not live: the
    grant ends for good, the entry is cancelled, nothing is sent, and a tracked job ends
    `failed` / `not_delivered`; not decidable: nothing is sent and the entry is left for
    the next cycle); and by the workflow engine before every step (not live or not
    decidable: the run ends `cancelled`, the refused step is not recorded as started,
    and no later step runs). A grant's own grant-bound run is checked by its run guard
    (`automationRunGuard`: run open, grant usable, run tenant active and in the grant's
    reach) before every step, dequeue and dispatch. Readers of a run see only "the
    run's origin was revoked"; the reason code is logged. Each refusal is kept: the
    grant ended, the entry cancelled, the run stopped. A steward action records no
    origin and is not checked: it is one operator-signed action with a short expiry and
    no API access.
  - *Not killed.* A script already running on an endpoint keeps running; only its API
    access ends.
  - *No origin, upgrades.* A grant with no known origin (stored before this release)
    and an origin of an unknown kind are refused at the relay; a run whose record names
    no origin (the registration hook, a credential with no account or key record, a run
    started before this release) is not checked by the engine, and its entries carry no
    origin, so the relay serves them nothing. During a rolling upgrade an N-1 node still
    serves relay calls without the origin check, and a grant created before the upgrade
    ends at its first relay call on an upgraded node; an N-1 node that disables a trigger
    does not record `LastDisabledAt`. Grants, queue entries, run records, triggers and
    accounts are durable, so a controller restart keeps every decision.

### Steward Auto-Upgrade via `desired_version` (Issue #2260)

Operators pin the steward version fleet-wide or per-tenant via the `steward.upgrade` cfg block:

```yaml
steward:
  upgrade:
    desired_version: "v1.4.2"
    allow_downgrade: false   # default; set true to permit rollback
```

**Inheritance:** `desired_version` and `allow_downgrade` flow through the normal cfg-inheritance tree (root → tenant → group → device). A child setting overrides the parent. Absence at a level means the parent value is inherited unchanged.

**How a steward converges to `desired_version`:**

1. The controller pushes a new steward binary to the endpoint via the `push_steward_binary` data-plane command. The steward downloads, verifies, and stages the binary under `{Root}/versions/{version}/{binaryName}`, then invokes the launcher's `swap` sub-command. On success, the staged version and path are recorded internally (`lastStagedVersion` / `lastStagedBinaryPath`).
2. On every cfg-convergence cycle (`TriggerConvergence`), the steward reads `desired_version` from its last received cfg. If it differs from the running version, the steward re-invokes the launcher swap against the already-staged binary without downloading again.
3. **Self-fetch when nothing is staged (Issue #2833).** If the desired binary is not already staged, the steward pulls it from the controller itself — no push required. It requests `GET /api/v1/public/steward-binaries-authenticated/{version}/{platform}/{arch}?tenant=...` over mTLS against the controller's HTTPS base, then verifies, stages, and swaps through the same pipeline as the pushed path. This makes declaring a `desired_version` sufficient on its own to converge a steward.
   - **HTTPS base:** by default the base is the controller URL the steward is configured to register with (the install `--controller-url`, else the compiled `ControllerURL`), normalized to `scheme://host[:port]`; it applies only when that URL is `https` with a host, so a steward configured with an `http://` URL or none at all has no base. `CFGMS_CONTROLLER_HTTPS_URL` is an optional override that replaces the default; an override that is not a valid `https` URL disables the fetch and is never replaced by the default. The same base serves the revocation manifest fetch.
   - **Route and authentication:** the route authenticates the steward by its own mTLS certificate (chain-valid, not revoked, a registered steward, not in a terminal status) and is the same route a pushed `download_url` names. Its budgets are 1 download in flight per steward and `steward_binary_download.max_concurrent` per controller node; over either the controller answers 429 with `Retry-After`. See [Fleet Upgrades](../deployment/fleet-upgrades.md).
   - **Fallback to the anonymous route:** when the authenticated route answers 404 under every tenant, the steward runs the same tenant order once more against the anonymous `GET /api/v1/public/steward-binaries/{version}/{platform}/{arch}?tenant=...`. A controller of an older release has no authenticated route and answers 404 for it, so a newer steward still converges against it. Any other answer from the authenticated route (403, 429, 5xx, a network error) ends the attempt without a fallback.
   - **Tenant resolution:** the steward requests its own tenant namespace first, then falls back to `default` — so a fleet-wide binary published under `default` reaches every steward, while a tenant may override for just its own devices. The steward only ever requests tenants it is registered under.
   - **Independent publisher verification:** the steward verifies the Ed25519 publisher signature against the **build-time-baked** `CFGMSPublisherIdentity`, over the version-bound `contentHash|version|platform|arch` composite (Issue #2834). The version/platform/arch fed to the check come only from the steward's own requested `desired_version` and detected `runtime.GOOS`/`GOARCH`, and the content hash is recomputed locally — never taken from a controller-supplied header. The `X-CFGMS-Publisher` response header is a hint only and can never select a verification key. This means a compromised controller cannot make a steward run an unsigned, altered, or rolled-back binary.
   - **Host-pinned + https-only:** the constructed URL's host is pinned to the controller transport host and the scheme must be https, so no cross-host fetch is possible.
   - **Degrade safe:** any failure (no HTTPS base, including an invalid `CFGMS_CONTROLLER_HTTPS_URL` override, network, sha/signature/version-binding mismatch, both tenants 404 on both routes) leaves the steward on its current version to retry next cycle; it never swaps an unverified binary.
4. If `allow_downgrade` is `false` (the default) and `desired_version` is older than the running version, the swap is blocked. Set `allow_downgrade: true` to permit explicit rollbacks.

**Downgrade guard:**
- Blocked unless `allow_downgrade` is `true` in either the running cfg or the controller-synced config cache (`upgradeAllowDowngrade`).
- This prevents accidental downgrades from misconfigured cfg pushes.

**Version tracking in DNA and heartbeats:**
- `steward.version` is injected into every DNA delta before publish. The controller stores it as a DNA attribute and exposes it in the fleet list API (`GET /api/v1/stewards`).
- Every heartbeat now carries a `Version` field, which `RecordHeartbeat` uses to keep the in-memory fleet registry current. `RecordHeartbeat` also persists last-seen and version to the shared steward store at a rate-limited interval (at most once per 30 seconds per steward, or immediately when the version changes), so every controller node reports the version and a last-seen for every steward, not only the node holding the session. The node holding the session shows the time in the last heartbeat; the others show the time of the last write (see [Fleet Status](#fleet-status)). Connection state, active sessions and live metrics stay node-local.

**Fleet visibility:** the steward API list response includes `version` (from `steward.version` DNA attribute) alongside `id`, `status`, and `last_seen`. Operators can filter and audit version skew across the fleet without a separate inventory tool.

## Orchestration

The controller coordinates operations that span multiple stewards. Individual stewards apply their own cfgs; the controller determines sequencing and timing.

### Batch Job Dispatch (Issue #2296)

Rolling-batch jobs are the primary orchestration primitive. A batch job:

1. Resolves a fleet selector to a list of steward IDs.
2. Partitions the list into waves of `batch_size` stewards.
3. Dispatches a `sync_config` command to each steward of a wave via the `RollingBatchExecutor`, one wave after the other.
4. Tracks per-step status in `BatchJobStore` (pending → running → completed/failed; a completed step that is rolled back ends `rolled_back`).

A job is `pending`, `running`, `paused`, `completed`, `failed`, `rolled_back` or `cancelled`. The last four are final. A job is `paused` either because an operator paused it (`PauseReason` `operator`) or because a wave failed in a job with no `previous_config_ref` (`step_failed`).

**REST API:**

| Method | Path | Permission | Description |
|--------|------|------------|-------------|
| `GET`  | `/api/v1/jobs` | `jobs:write` | List the caller's jobs |
| `POST` | `/api/v1/jobs` | `jobs:write` | Submit a rolling-batch job; returns 202 Accepted with job ID |
| `GET`  | `/api/v1/jobs/{id}` | `jobs:write` | Poll job status and step table |
| `POST` | `/api/v1/jobs/{id}/pause` | `jobs:write` | Stop the job from starting further waves |
| `POST` | `/api/v1/jobs/{id}/resume` | `jobs:write` | Continue an operator-paused job |
| `POST` | `/api/v1/jobs/{id}/cancel` | `jobs:write` | End a pending, running or paused job |

**CLI:**

```
cfg job submit --selector <expr> [--batch-size <n>]   # default batch-size 10
cfg job status <job-id>
cfg job pause <job-id>
cfg job resume <job-id>
cfg job cancel <job-id> [--yes]                        # asks for confirmation unless --yes
```

`cfg job pause`, `resume` and `cancel` call the route of the same name and print the job's new status. `cfg job status` shows the pause reason of a paused job and the job's control actions (action, actor, time). The web "Batch jobs" table offers the same three actions on each row: Pause for a running job, Resume for a job an operator paused, Cancel (after a confirmation) for a pending, running or paused job.

The executor runs asynchronously — the HTTP response returns immediately with the job ID. Callers poll `GET /api/v1/jobs/{id}` for progress.

**Pause, resume and cancel:** pause stops a pending or running job from starting further waves, resume continues a job an operator paused, and cancel ends a pending, running or paused job. A job in a state that does not allow the action answers `409 JOB_STATE_CONFLICT`: a job paused with `step_failed` can only be cancelled, a job with a wave still running cannot be resumed, and a final job accepts no action.

Pause and cancel stop new sends only. A command a steward has already received runs to its end, and a wave in flight settles and its result is kept. After a cancel no forward and no rollback command is sent, and a cancelled job cannot be resumed. A resume sends only to the targets no wave has started for and completes the job when none is left. Because a resume makes the controller send, it re-checks, as a submit does, that the caller may write to the tenant of every steward the job targets, and refuses when a target is no longer in the fleet. The routes need `jobs:write`, with no assurance or presence requirement, so a cancel is as reachable as a submit. Each action is recorded on the job with the acting principal and the time, and each successful one writes one audit event.

The executor reads the job's control state from the store before every wave, so an action accepted by any node that shares the store reaches the node that runs the job. A resume starts a new run on the node that accepted it.

**Rollback:** a job submitted with `previous_config_ref` has a baseline to return to. When a wave fails in such a job, the controller sends compensating `sync_config` commands, with the baseline as the `config_ref` param, to the stewards of every step that had completed. The failed wave itself is not rolled back.

The controller gives each completed step one rollback job ID and saves it on the step before it sends that step's compensating commands. Each of those commands carries the ID as the `rollback_job_id` param. If the save fails, the controller logs the error and still sends the commands. A step whose stewards all acknowledge ends `rolled_back`; a step with a steward that did not acknowledge stays `completed` and the job ends `failed`. The step keeps its rollback job ID in both cases.

`GET /api/v1/jobs/{id}` returns the ID as the step's `RollbackJobID` (empty for a step that was not rolled back). `cfg job status` shows it in a `ROLLBACK JOB` column, and the web batch job panel shows it on the wave.

**Storage:** a batch job, its targets and its steps are stored by the configured storage provider, through the provider's `BatchJobStoreCreator`:

| Deployment | Store | Visibility |
|------------|-------|------------|
| Controller cluster | Shared database provider (`cfgms_batch_jobs`, `cfgms_batch_job_steps`, tenant row-level security) | Every node reads the same jobs: `GET /api/v1/jobs` and `GET /api/v1/jobs/{id}` answer the same on any node, whichever node accepted the job |
| Single node | SQLite provider (`batch_jobs`, `batch_steps` in the controller's SQLite file) | That node |

Jobs survive a controller restart. The controller keeps no batch job in memory only: when the storage provider supplies no batch job store, every job route (`POST /api/v1/jobs`, `GET /api/v1/jobs`, `GET /api/v1/jobs/{id}` and the pause, resume and cancel routes) answers `503 SERVICE_UNAVAILABLE`.

When the controller has no command publisher (no transport configuration or no certificate manager), the batch job store is still wired but no executor is built. `POST /api/v1/jobs` and `POST /api/v1/jobs/{id}/resume` answer `503 SERVICE_UNAVAILABLE` without storing a job or changing one. `GET /api/v1/jobs`, `GET /api/v1/jobs/{id}`, pause and cancel need only the store and work as usual.

### Orchestration Model

```
Admin triggers operation
        │
        ▼
Controller plans execution order
(considering dependencies, roles, cluster membership)
        │
        ▼
Batch 1: [steward-A, steward-B]  → wait for completion
Batch 2: [steward-C]             → wait for completion
Batch 3: [steward-D, steward-E]  → wait for completion
        │
        ▼
Operation complete (or rolled back on failure)
```

### Dependency Awareness

The controller understands infrastructure relationships:

- **Cluster membership** — which stewards belong to Hyper-V clusters, SQL clusters, etc.
- **Infrastructure roles** — domain controllers, DNS servers, DHCP servers
- **Quorum requirements** — how many nodes must remain online during updates
- **Service dependencies** — which services depend on which infrastructure roles

This knowledge informs operation sequencing:
- Never update all domain controllers simultaneously
- Respect Hyper-V cluster quorum during rolling updates
- Drain a node before rebooting, ensure it rejoins before proceeding
- Pause the rollout if a batch fails

### Coordinated Operations

| Operation | Orchestration Behavior |
|-----------|----------------------|
| **Rolling cfg update** | Push cfg to stewards in batches, verify convergence success before next batch |
| **Coordinated reboot** | Drain workloads, reboot in sequence respecting quorum, verify node health before proceeding |
| **Cluster-aware patching** | Patch one node at a time, live-migrate VMs, verify cluster health between nodes |
| **Emergency rollback** | If a batch fails, halt rollout and optionally push previous cfg version to affected stewards |

## Workflow Engine

The workflow engine serves three roles:

1. **Desired-state engine for cloud resources** — brings the same Get/Set convergence model to SaaS platforms that stewards bring to local devices
2. **Orchestration and data sync between services** — keeps third-party platforms in sync with CFGMS-managed endpoints and each other
3. **Integration platform** — connects services together via workflows, with extensible node types

Integrations are organized by type. Initial integrations focus on MSP operational needs, with additional categories added based on demand:

| Integration Type | Purpose | Examples |
|-----------------|---------|----------|
| **PSA / Ticketing** | Asset sync, ticket routing, client management | Service desk platforms |
| **Distribution / Licensing** | License provisioning, reconciliation, billing | Distributor marketplaces |
| **Cloud Identity** | User/group management, policy enforcement | M365, Azure AD, Google Workspace |
| **Endpoint Management** | Device configuration, compliance | CFGMS stewards (Windows, Linux, macOS) |

### Design Principle: Same Mental Model

Configuring an M365 conditional access policy should feel like configuring a firewall rule on a steward. The admin writes a resource block in a cfg, declares desired state, and the system converges. The difference is where it executes — not how the admin thinks about it.

```yaml
# These should feel the same to an admin:

# Runs on steward (local device)
resources:
  - name: web-firewall
    module: firewall
    config:
      rules:
        - name: allow-https
          port: 443
          action: allow

# Runs on controller (cloud API)
resources:
  - name: mfa-policy
    module: conditional_access
    config:
      name: "Require MFA for all users"
      state: enabled
      conditions:
        users: all
      grant_controls:
        require_mfa: true
```

### How It Works

The workflow engine hosts **workflow modules** that implement the same Get/Set contract as steward modules, but execute against external APIs instead of local system state. The M365 family (auth, conditional-access, intune-policy, entra-group, entra-admin-unit, entra-user, entra-application) lives at `features/workflow/modules/m365/` and is the first set of these.

1. **Get** — Query the external API for current resource state (e.g., read current conditional access policies from Entra ID)
2. **Compare** — Engine compares current state against desired state from the cfg
3. **Set** — If drifted, call the external API to converge (e.g., create/update the policy)

This means externally-managed resources get the same convergence loop as local resources — scheduled re-checks detect drift (someone changed a policy in the portal), and the controller corrects it.

### Event Hooks for Workflow-Managed Resources

No inbound route delivers events to a workflow trigger yet: the controller has no webhook listener and no log or SIEM event feed that fires a trigger. An event trigger can be set up (API, `cfg`, web console) and its firing is tested in-process, but how an event reaches it is planned separately.

Planned event sources, not yet delivered:

- **Log ingestion** — consume audit logs from M365, Azure, AWS to detect changes in near-real-time
- **Webhook receivers** — receive change notifications from cloud platforms

When delivery exists, a detected change would trigger a convergence check for that resource.

### Imperative Workflows

Not everything is desired state. The workflow engine also supports imperative operations:

- **User provisioning** — onboard a new employee across M365, create mailbox, assign licenses
- **Scheduled tasks** — recurring license reconciliation, report generation
- **Event-driven automation** (planned; no inbound route delivers events to a trigger yet) — respond to alerts, webhooks, or steward events

These are authored as step sequences, not convergent cfgs. They execute once (or on schedule) and report results.

### Manual Runs: Target Tenant and Run Record

A person's or API key's manual run (`POST /api/v1/workflows/{id}/execute`) acts in exactly one tenant; the caller's own permissions authorize the start there (ADR-036 Amendment 3 point 7), and the run's permissions come from the permission list of the version it runs, as for an owner or grant run. A tenant-scoped caller names that tenant with `?tenant=`: its own tenant or a descendant. Any other value gets the same `404` an unknown tenant gets, so the answer is no existence oracle. A root caller still needs an ADR-025 crossing for a client tenant, and so does a caller whose own tenant is the root tenant without being root-scoped; both get the same crossing challenge, and their target resolves names in that tenant only. Root-tenant membership is decided from the caller's own tenant record and fails closed (`503`) when it cannot be confirmed. The workflow read routes and the execution read and cancel routes take the same parameter; the write and trigger routes do not. A refused target is audited under the caller's tenant.

The workflow name resolves along the chain from the target tenant up to the caller's own tenant, and above it, up to but not including the root tenant, only through share records (see Shared Workflows below). In a targeted request a name is never resolved silently between holders: `?origin=` names the holder, a single holder is used only when it is the caller's own tenant (a share above the caller is used only when no tenant up to the caller holds the name), and anything else answers `409` `WORKFLOW_NAME_AMBIGUOUS` with the holder tenant IDs; a targeted list shows every holder's entry with `origin_tenant`. An execution is visible only to a request for which its definition owner is a holder of the name. The engine refuses a start whose executing-version owner and run-record owner differ, so Publication verification and the definition always use the same owner. The execution runs and is stored in the target tenant, never in the tenant that owns the version. When the owner is an ancestor, the engine verifies the version's Publication against the owner tenant (`WithExecutingVersionOwnedBy`, read by the verifier through `workflow.PublicationTenant`); its script steps read, pin and dispatch the script from the owner tenant's library while selecting devices in the run tenant; and nested workflow references resolve in the owner tenant's store. The run tenant therefore cannot substitute a workflow or a script of its own.

Every manual run and every automation-grant run carries a durable run record (`WorkflowExecution.Record`, persisted in the execution store payload and in an approval checkpoint): who started it (`user`, `api_key`, `automation_grant`, `trigger` or `relay`, with the ID; `relay` is a workflow a script run started through the steward relay), the authority (`caller` or `grant`), the semantic version that ran, the owner tenant when it is not the run tenant, and the fan-out ID for a run of an MSP-wide run. Nested runs inherit the record without the version. A trigger-fired run carries one too: started by the trigger (`trigger`, with the trigger ID), authority `owner`, the pinned version. A manual run is audited as `workflow.run` under the run tenant when it starts; a refused target is audited as denied under the caller's own tenant. The engine's run-finished hook (`workflow.WithRunFinishedHook`, called from `saveExecution` once per execution, after the terminal snapshot is stored; wired in `initializeWorkflowHandler` to `api.RunFinishedAuditHook`) records `workflow.run.finished` under the run tenant for every execution that carries a run record: the final status, execution ID, who started it, version, owner tenant and fan-out ID, no inputs or error text. It covers runs that finish after an approval resume, runs an approval rejection fails, cancelled runs and starts the engine refused; it needs the execution store.

**Every run start passes one check** (Epic #6900). A run is a trigger of content. `api.Server.authorizeRunStart` (`features/controller/api/trigger_fire.go`) is the one function that decides whether a start may happen, for every origin: a person's manual run and each fan-out target (`WorkflowHandler.launchManualRun`, through the `runStartFn` wired in `SetWorkflowHandler`; unwired, a manual start is refused), a trigger fire (`AuthorizeTriggerFire`, below) and an automation grant's workflow start (`requireGrantStart` in `handlers_automation_workflow_run.go`). It checks, in order, a trigger's run-now caller who is not the owner (`runNowCallerRefusal`, before anything about the trigger is read: the caller holds `workflow:execute` and passes `callerMayTriggerInScope`, which applies `personMayTriggerIn`, and for a run under grants each grant's reach, to every tenant the scope names), that the origin is live (`runStartOrigin`: a person is present; a trigger is active, owned and pinned and its owner's account, read fresh, exists or its owner was deleted without having been root-bound (`deletedFireOwner`, below) (a disabled owner still runs, Epic #6490, while the pinned version verifies: `VerifyPublication` does not read the publisher's account state, so a version the disabled or deleted owner published keeps verifying until an administrator revokes what that person set up, see [workflow publication](#workflow-publication)); a grant, read fresh, is neither revoked nor expired), that the origin may trigger the content in each run tenant (`mayTriggerIn`: a person passes `personMayActIn` (`unboundMayTriggerIn` for a principal without an account) in that tenant, `workflow:execute` with an account read fresh through `ownerMayRunIn`, an API key within its tenant's subtree and the ADR-025 crossing below the root tenant, an unbound admin credential only in the tenant its request admitted; a trigger's owner `ownerReachAllows` (only the root rule: a root-scope or root-tenant owner below the root tenant needs an active ADR-025 crossing, a root agent never), or under a grant the grant's reach; a grant's run tenant exists, is active and lies in its reach), and the content (`runStartContent`: a trigger's pinned version through `loadPublishedVersion` and the pinned hash; a person's shared version against the share's content hash and its publication in the owner tenant (a person's own run is not pinned: an unpublished version of the person's own or an inherited library may run, and a version that carries a publication must verify now through `personPublicationRefusal`, with or without a script step, else `version_not_verified`, answered `409 WORKFLOW_PUBLICATION_NOT_VERIFIED`; a start a script of a run of a trigger under no grant asks through the relay (`runStart.automatic`) must name a version that is published now, also refused `version_not_verified` in `automaticPublicationRefusal`: a Publication that verifies, or for a script's one-step workflow `verifiedScriptRunVersion`); a start that runs only the one version it names (a trigger, any start under a grant, a shared version, and that relay start of a trigger's run) refuses a version that calls other workflows (`callsOtherWorkflowsRefusal`, `calls_other_workflows`; a person's own run is not refused for it, and the engine checks each version it calls when it loads, see [grant-bound workflow runs](#grant-bound-workflow-runs) and `workflow.NewComposedWorkflowCheck`); under a grant, approval for automation in every target). A start the start check refuses never reaches the engine; one the engine refuses at admission is answered the same way. Nothing else is checked at start: what the run may do is the content version's permission list, enforced by the engine. Triggers carry no permission list of their own; a request body that sends the removed `setup_grant` field is refused `400 removed_field`, and a stored trigger that carries one loads with the field ignored. The registration approval hook (`WorkflowApprovalHook`) is not a start a person or an owned trigger makes and does not pass this check; it runs the tenant's latest `steward-registration-approval` version under that version's permission list.

**Workflow triggers fire through one check** (ADR-036 Amendment 3 point 3). Every trigger stores an owner and one pinned, published version. Every fire path — the cron scheduler (`CronScheduler.executeDueTrigger`) and run now (`TriggerManagerImpl.ExecuteTrigger`) — ends in the controller's `workflowEngineAdapter.TriggerWorkflow` (`features/controller/server/server.go`), which runs `trigger.Firer`: it re-reads the trigger from the trigger store (`TriggerManagerImpl.LoadTriggerForFire`; only the caller's ID is used, and a trigger gone from the store is refused with `trigger_not_active`, dropped locally and nothing is written), asks `api.Server.AuthorizeTriggerFire` about that private copy and starts nothing unless it allows. `AuthorizeTriggerFire` is the trigger origin of the one start check, `authorizeRunStart` (below). A missing check refuses every fire (`authorization_unavailable`). The check fails closed and runs in this order: the trigger is active (`trigger_not_active`); it has an owner (`owner_unknown`); it has a pinned version (`no_pinned_version`); the owner's account, read from the account store and never from the cache (`loadAccountByIDFresh`), can be read (`authorization_unavailable`, also when no store is wired), and exists; an owner with no account record is decided by `deletedFireOwner` on the deleted-account record (`deletedAccountByID`, `handlers_accounts.go`) that the account delete writes before it removes the account record, under its own secret type `deleted-account` and the key `deleted-account-<id>` in the one system storage tenant (one record per account ID, read by that key, never by a listing), which no account read, list or login filter matches (a failed write fails the delete and removes nothing; an account record with no ID gets none, since no trigger can name an empty owner); a record that does not decode or is not consistent (its ID, key and kind, and exactly one of root scope with no tenant or a real tenant) refuses (`authorization_unavailable`, no stop); a record of an owner who was not root-bound (not root-scope, tenant not the root tenant) is the owner, and its reach is decided as a live owner's; with a root-bound record or none (a delete by an earlier release, or a record lost) a trigger of the root tenant runs, its owner read as an account of the root tenant, and any other trigger is refused (`owner_deleted`; it stops the trigger only when the stored `last_fire` shows the owner missing since at least `ownerMissingStopAfter`, five minutes, because a store that skips an unreadable record would otherwise stop a trigger on one transient read); a deleted-account read error or a root tenant that cannot be resolved refuses (`authorization_unavailable`, no stop); a disabled owner is not refused (Epic #6490: an access change keeps the owner's triggers running while the pinned version verifies; `owner_disabled` is no longer produced; a version the disabled owner published keeps verifying until what that person set up is revoked); for grant authority `readGrant` reads the grant (below); the targets (`scopeTargetCandidates`, then `mayTriggerIn` for each): the scope resolves now into candidate tenants (`own`: the trigger's tenant; `tenants`: the stored list; `clients`: the active direct children through `directChildren`, the function the manual fan-out's `all_clients` uses, with inactive children dropped), and a listing error, an unknown stored mode or a wide scope for a root owner or root-tenant trigger refuses (`authorization_unavailable`); each candidate must still exist, be active and lie in the trigger tenant's subtree (else dropped `tenant_unavailable`; a `GetTenant` or `IsTenantAncestor` read error refuses the fire with `authorization_unavailable`) and the owner's reach must allow it (`ownerReachAllows`: the owner's own permissions are not read; a root-scope owner and a root-tenant account that is not root-scope reach a tenant other than the root tenant only under an active ADR-025 crossing, a root agent never, and `authorization_unavailable` when the root tenant cannot be resolved; else dropped `owner_lost_access`); `clients` candidates past 200 are dropped `over_limit`; with none left the fire is refused (`owner_lost_access` when every drop was that, else `no_target`, also when there was no candidate at all), never stopped; a fire whose context carries the tenant trusted ingress mapped its event to (`trigger.WithEventTenant`, `features/workflow/trigger/fire.go`; `narrowToEventTenant`) runs only in that tenant, and only when it is one of the targets kept (in the trigger's scope, available, and inside the owner's or the bound grant's reach), else it is refused (`event_tenant_outside_scope`, never stopped); that tenant is never read from the event payload, the trigger's variables or workflow inputs; nothing else may add a check (a run now by a person who is not the trigger's owner was decided before all of these: `run_now_not_permitted`, a `FireRefusal` with `Caller` set that `Firer` audits with `run_now_by`, returns as a forbidden `SetupError`, answered `403`, and never stores as the trigger's `last_fire`); then the pinned version loads from the trigger's tenant, its publication verifies and its content hash equals the `workflow_hash` pinned at set-up (`version_not_found`, `version_not_verified`, and `authorization_unavailable` for a version that cannot be read; the trigger list and read mark an active trigger whose version is not found with `cannot_run`, `Server.pinnedVersionFor`; the same `loadPublishedVersion` the set-up check uses to pin the hash). Set-up and claim apply the full owner test (`ownerMayRunIn`: enabled, `workflow:execute` in the tenant, and the same root rule through `ownerReachAllows`; `permission_missing`). An allowed fire starts the pinned version, never the latest, once in each target (`Firer.startPlan`) with `ctxkeys.TenantID` set to the target, the version named as the executing version (owned by the trigger's tenant when the target differs) and a run record (trigger, `owner`, version, owner tenant); one failed start does not stop the others and is listed in `last_fire.runs`; the run carries neither the caller's cancellation nor its identity, and its tenant never comes from an event payload or the trigger's variables. A fire whose scope is not `own`, or with more than one target, is a fan-out: a fan-out id on every run record and in `last_fire`, and a `workflow.RunFanout` record under the trigger's tenant through `RunFanoutStore` (the composition root passes one over the config store the fan-out routes read), written before the first start (a failure there, no store or no id refuses with `record_unavailable` and starts nothing), after each target and when complete, so the existing fan-out reads show it. A start that panics is recovered as that target's `start_failed`. The full `trigger.fire` event is audited under the trigger's tenant; each target gets a copy naming only its own run, and each dropped tenant a denied event under the trigger's tenant and a denied copy under its own. A refused fire gets a denied copy under each tenant the scope covers, or for an event only under the event's tenant unless the fire stopped the trigger (`Server.tenantsWithoutRun`, `features/controller/api/trigger_fire.go`). A tenant without a run that is outside the subtree of the trigger's tenant gets none, and no copy names another target or dropped tenant. A failed start is recorded on its run with a reason (`startFailureOf`, `features/workflow/trigger/start_failure.go`), the refused execution's id and, for a refused step or refused inputs only, that refusal's sentence, at most 512 bytes (the history keeps no sentence); the fan-out record gets the same reason. The outcome (`started`, `refused`, or `failed` when no run started, with the runs' one reason or else `start_failed`) is stored on the trigger and audited as `trigger.fire`. `TriggerManagerImpl.RecordTriggerFire` re-reads the stored record, sets only `last_fire` (and, while the stored owner is still the one decided on, `stopped` and status inactive) and computes `last_fire.since` from the record it re-read, and writes back only status and payload through the store's conditional update (`business.TriggerStateUpdater`, SQLite and PostgreSQL), which applies only to an unchanged record, never re-creates a deleted one and leaves `updated_at` alone except for a stop; for a schedule trigger it also compares the stored payload with the one read, so two fire records that overlap both count; it tries ten times and then drops the fire record. A scheduled fire also counts the failed starts in a row and sets the stop of `error_handling` (`schedule_failures`, `features/workflow/trigger/schedule_failures.go`): the trigger stays active, `Firer` starts nothing for a due time on any node, and every change of the trigger removes it. A store without the conditional update gets no write; the record stays on the firing node. The store I/O runs outside the manager lock, and `Stop` releases that lock before it waits for the handlers' in-flight fires. An admin's disable clears `stopped`, except a revocation. **Revoking what an owner set up** (Epic #6490): `TriggerManagerImpl.RevokeTriggersOwnedBy` (`features/workflow/trigger/revoke.go`, the `trigger.OwnerSetUp` interface) lists every stored trigger the account owns, in every tenant, and makes each inactive with `last_disabled_at` now and `stopped` `{reason: owner_access_revoked, at, by}` through the same conditional update, applied only while the stored owner is still that account (a trigger claimed by someone else or deleted meanwhile is left alone, an already revoked one is not written again); a store without the conditional update fails the revoke. Each revoked trigger is unregistered and audited as `trigger.revoke` under its tenant (a failure as a `trigger.revoke` failure). The stop records whether the trigger was active (`resume_active`), and a fire's stop never replaces a revocation. Enable refuses a revoked trigger (`409 TRIGGER_REVOKED`), an update or a disable keeps it revoked, and only a claim lifts it, re-activating the trigger only when it was active when revoked. **Writes of an existing trigger are conditional** (`features/workflow/trigger/conditional_write.go`): an update, enable, disable and claim decide on the stored record read at that moment (this node's copy when it is current; otherwise, for example when its reload failed on this node, the trigger rebuilt from the record, which the next reconcile loads with its credentials; this node's own copy is unregistered before the write) and write the whole record through `business.TriggerConditionalStorer.StoreTriggerIfUnchanged` (SQLite and PostgreSQL), applied only while the stored `updated_at` is still the copy's; they also re-read the stored record at write time and carry a revocation forward (update, disable) or refuse (enable). A lost compare is decided once more on the fresh record, then answered `409 TRIGGER_CHANGED` and audited once as a failure; the success of an update or claim is audited only after its write applied. Everything after an applied write (registration, the success audit, an undo, the failure event, the credential clean-up) runs detached from the request with a 30-second limit. A registration or an audit that fails undoes the write (written back over what was just written, with the old credential references) and the change is answered `503 audit_failed` as not made; when the undo does not apply either, the write stays, a failure event records that it was not undone (`register_failed_not_undone` or `audit_failed_not_undone`), this node drops its copy until the next reconcile and the answer does not claim the change was not made. Webhook credentials are stored under a fresh name per write (`trigger-<id>-<kind>-<random>` in the trigger's tenant), which the record references; enable, disable and claim keep the stored references, an update stores the credentials its body names. A write the store refuses cleanly (a refused create, a lost compare) or that is undone deletes the credentials it stored and leaves the stored trigger's credentials in effect; after a store error that leaves open whether a write applied, the stored record is re-read and only credentials it does not reference are deleted (none when the re-read fails); the credentials a write replaced are deleted only once it is final. Reads, reloads and the trigger delete follow the record's references, so records written with the earlier fixed names keep working; a claim lifts a revocation only when it was decided on a read that showed it. A store without the capability keeps the unconditional write with only the revocation carry-forward. A fire's stop no longer copies the new `updated_at` onto this node's copy, so the next reconcile reloads the whole record. An update registers the trigger with its handler only when it is active. Accepted rolling-upgrade limit: a node of the previous release that enables or updates a revoked trigger clears the revocation. The API offers it with the account change (`revoke_set_up` on `PUT /api/v1/accounts/{username}`, `?revoke_set_up=true` on the account delete and the role revoke) after that change is written, and on its own (`POST /api/v1/accounts/{username}/revoke-set-up`, `handlers_accounts.go`); `GET /api/v1/accounts/{username}/set-up` lists what it would stop. For a deleted person, `GET /api/v1/deleted-accounts` (`account:list`) lists the deleted-account records the account list would show for a live account in the record's tenant (`listedAccountTenant`, a listing of the system storage tenant by secret type; a record that does not decode is counted in `skipped`, never named), and `POST /api/v1/deleted-accounts/{id}/revoke-set-up` (`account:update`, its assurance) and `GET /api/v1/deleted-accounts/{id}/set-up` (`trigger:manage` and `account:get`) read the record by its key (`deletedAccountByID`; a live account record with that ID wins) and decide the caller's scope with the live-account rules (`accountChangeAllowed`, `accountReadable`); an unknown ID, an ID outside the caller's scope and a record that is not valid answer the same `404`. The revoke runs `revokeSetUpIf` with the account ID and audits `account.set_up_revoked` with `deleted: true` under the record's tenant. Each trigger write, a stop included, stores an `updated_at` later than the one it replaces: the later of the writer's clock and the stored value plus one microsecond (`business.NextTriggerUpdatedAt`; the PostgreSQL store applies it in its upsert, the SQLite store reads and writes in one `BEGIN IMMEDIATE` transaction). Another node's reconcile treats any difference in `updated_at` as a change, so it sees every change, also when two writes land in the same tick of a coarse wall clock, and the conditional update of a fire record never applies over a change stored after its read. A stop unregisters the trigger on every node through the reconcile; a plain fire record does not change `updated_at`, so each node's reconcile (every list and read, and every 15 seconds) takes only `last_fire`, the fire history and `schedule_failures` from the stored payload when it changed, without registering the trigger again (`refreshFireFieldsLocked`, `features/workflow/trigger/fire_refresh.go`; not for a store without the conditional update, where the record stays on the firing node). The check decides on the trigger as read when the fire starts: a change stored after that read does not stop that one run. A refused run now answers `409` with the reason code. `GET /api/v1/triggers` and `GET /api/v1/triggers/{id}` answer the publication state of an active trigger's pinned version (`pinned_publication`), and every trigger answer decides it, `last_fire` (its publication and each run's `error_detail`, which names steps) and a refused run now's state by one rule (`api.Server.triggerNamesWorkflows`, per request, applied on a copy): called workflows are named to every caller except a script on the relay whose run's authority may not list workflows in the trigger's tenant. Set-up checks a scope against every tenant it names (for `clients`, every current active child): in the trigger tenant's subtree and `ownerMayRunIn` for the creator, else one identical `404` `scope_tenant_unavailable`; root owners and root-tenant triggers keep scope `own` (`scope_root_unsupported`). A trigger bound to an automation grant is authorized by it and its runs are grant-bound runs, whose permissions still come from the pinned version's permission list: `readGrant` reads the grant fresh (revoked or expired stops, missing stops after five minutes, unreadable refuses), `grantReachDecision` replaces the owner's reach per target with the grant's reach, `approvedForAutomation` requires approval for automation per target, and the plan's `Starter` (`grantFireStarter`) opens a binding per target with `AutomationRunStore.Begin` and starts it through `startGrantRun`, the grant-bound start the grant workflow route uses; the binding is ended when the execution is done (a binding left open by a controller stop expires after `MaxAutomationRunLifetime`).

An approval step files its approval under the run tenant. `GET /api/v1/workflows/approvals` and `POST /api/v1/workflows/approvals/{approval_id}/decision` take `?tenant=` with the same target decision as the read and run routes, so the operator who started a run in a client tenant lists and decides its approval there.

**MSP-wide runs are one run per tenant** (ADR-036 Amendment 3 point 6). `POST /api/v1/workflows/{id}/fanout` runs the caller tenant's latest version across named tenants of its subtree or every active direct child of its tenant (at most 200; a suspended client is not a target of `all_clients`). The handler (`handlers_workflows_fanout.go`) decides every target with the targeted run's decision (`Server.workflowTarget`) before anything starts; one refused target refuses the whole request with the unknown-tenant `404` and a denied `workflow.fanout` under the caller's tenant. A root-scoped caller and a caller in the root tenant are refused (`409` `FANOUT_UNAVAILABLE`), so a run set never spans MSPs. It then stores a fan-out record (`workflow.RunFanout`, config store namespace `workflow-fanouts`, under the caller's tenant, by `workflow.RunFanoutStore`) with every target `pending`, and starts the targets one after another through the targeted manual run's start path (`launchManualRun`): each run has `ctxkeys.TenantID` set to its target only, its own run record with the shared fan-out ID, its own `workflow.run` audit event under its tenant and its own outcome. Each target is decided again right before its start (`Server.fanoutTargetStillAllowed`, the same decision): one the caller can no longer act in is recorded refused with `target_unavailable` and gets no run. A target whose start the engine refuses is recorded as refused with `start_refused`. Neither stops the others. The record is stored after each attempt and marked `complete` after the last; when the controller stops midway, the record keeps `starting`, the attempted targets keep their outcome and the rest stay `pending`, and nothing resumes them. One `workflow.fanout` event under the caller's tenant names every target and its outcome. `GET /api/v1/workflows/fanouts/{fanout_id}` returns the record to its own tenant only, with each run's live state read from its tenant through `Engine.GetExecution` after the target is decided again; a target the caller can no longer act in shows its stored outcome only. The starts happen inside the request (the route moves its response write deadline to 5 minutes); one fan-out per caller tenant is being started at a time in one controller process (an in-process guard, `409` `FANOUT_IN_PROGRESS`), each run gets a deep copy of the inputs and variables, and the body is capped at 256 KiB. A fan-out is not idempotent. This route is the person-started fan-out. A schedule or trigger fans out through its own fire path instead (see the workflow trigger check above): a fire whose scope is not `own`, or that has more than one target, is one run per tenant under the trigger's pinned version, with a `workflow.RunFanout` record under the trigger's tenant that names the trigger as its starter, so `GET /api/v1/workflows/fanouts/{fanout_id}` reads it the same way.

### Run Now of a Library Script

Running a library script now is one act (Epic #6900): a person picks a published script version, the targets and the parameter values and runs it with one request, `POST /api/v1/workflows/script-run-<id>/execute` (`workflow:execute`, the one start check: a person signs the run, and that signature is the request's one tap; a scoped API key holding `workflow:execute` passes it with no tap and no signature, its run never operator-origin). The person needs no `workflow:publish` or `workflow:write`, and no `script:admin`: the library read that picks the script (`GET /api/v1/scripts`, `GET /api/v1/scripts/{id}`) and the run-state read (`.../run-workflow`) admit `workflow:execute` too, in the tenant the check passes in. For a caller without `script:admin` the library read answers the run-pick view (`ScriptRunPick`: id, name, description, shell, version and declared parameters; no content, hash, signature, default, DNA binding, privilege setting or permission list), shaped from the same tenant-filtered read (`listScriptsForCaller`, `getScriptForCaller`); `requireScriptLibraryRead` gates it through `requireEitherPermission`. A caller without `workflow:read` can start a run but not read its execution for the run id. `workflow.BuildScriptRunWorkflow` (`features/workflow/script_run.go`) builds, deterministically, the one-step workflow of a script version: named `script-run-<script id>` and numbered as the script version, whose one `script` step pins that script version and reads the run inputs: `target_input: targets` (a device selector) and `parameter_inputs` mapping each declared parameter to the input `param_<name>`. The one-step workflow adds nothing to the script version, so it is never saved, published or read from the workflow store: wherever the controller resolves `script-run-<id>` at version V in run tenant T (the execute route, a trigger's set-up pin and fire, the execution reads by workflow id, the run-workflow state) it resolves script `<id>` version V through T's library chain up to the root tenant (inherited scripts included, owner tenant recorded; `Server.deriveScriptRun`, `features/controller/api/handlers_workflow_publish.go`) the way a workflow name resolves: every tenant of the chain whose own library holds the id is a holder (`Server.scriptRunHolder`), `?origin=` picks one, and more than one holder, or in a targeted request a single holder strictly below the ceiling (nearer the target than the ceiling tenant), is `workflow.AmbiguousWorkflowError` (`409` `WORKFLOW_NAME_AMBIGUOUS` with the holders; a trigger's set-up and fire resolve in the trigger's tenant and count it as `version_not_found`). It builds the workflow (`workflow.BuildScriptRunWorkflow(owner, vs)`, whose step carries `script_approval_hash`, the script version's `ScriptApprovalHash` in the owner tenant, so the canonical hash binds the owner and the script content), and treats it as published only while a person published the script version with a tap (`Server.scriptVersionPublished`, `handlers_scripts_publish.go`). Nothing is published or stored at run time.

A script version is published by a person when either holds, read fresh at every check: a publication record (`ScriptPublication`) bound to its current approval hash, which `POST /api/v1/scripts` and `POST /api/v1/scripts/{id}/versions` (`script:publish`, a tap, a person's channel) write after the `script.publish` audit event and the version store (an identical re-publish, which stores nothing new, writes it again, naming the latest publisher), and that still stands; or an approval given with a tap (`content-approval:approve`, method `approve-tap`, bound to the same hash) that still stands. A record stands by the rule of a workflow publication (Epic #6490, `api.Server.personRecordStands`): the person's account, read fresh, exists, or, after it was deleted, the controller holds that person's deleted-account record (written by `DELETE /api/v1/accounts/{username}`; `api.Server.accountOrDeletedRecord`), and a person deleted with no such record (an account removed as an earlier release did) leaves nothing that stands; whether the account is enabled, or holds `script:publish` or `content-approval:approve` now, is not read; and the person's set-up revocation record (`setUpRevokedAt`) revokes the record when it reaches the time the controller wrote when it stored it (`ScriptPublication.PublishedAt`, `ContentApproval.ApprovedAt`) by `workflow.SetUpRevocationReaches`, the rule `workflow.PublicationRevoked` also uses: a record made before the revocation, or within the one-minute skew allowance after it, is revoked. A failed read of the account, of the deleted-account record or of the revocation record is an error: the version is not run. An identical re-publish after that writes a new record with a new time, which stands. `scriptVersionPublished` is this decision for the run-workflow state route, run now and the engine's verifier (`VerifyScriptRunWorkflow`) alike. The record is written only when the approval hash of the version the person submitted (`script.PublishResult.Submitted`) equals the stored version's; otherwise the publish answers `PUBLISH_INCOMPLETE` and no record is written. The record is kept by `ContentApprovalStore` (the only product code that names the namespace) in the `content-publication` namespace and read only when the store wrote it (its source tag), as approvals are; git sync refuses a binding into it and into `content-approval` and `content-library-mode` (`pkg/gitsync` `reservedNamespacePrefixes`). A principal with no account (an admin certificate) writes no record. A script version written to the library any other way, such as by git sync, never runs now until a person publishes or approves it with a tap; a changed version (another approval hash under the same id and version) has no record. There is no other exception to the Publication gate: a script step outside an automation grant still runs only from content a person published with a tap.

The engine admits the run on that decision. `workflow.WithScriptRunVerifier` gives the engine `api.Server.VerifyScriptRunWorkflow` (wired in `features/controller/server/server.go`); a workflow named `script-run-*` is verified only by it, never by a stored Publication. At every start it reads the script version from the owner tenant's library (`workflow.PublicationTenant`), rebuilds the workflow and requires its canonical hash to equal the executing version's, requires `scriptVersionPublished`, and returns the content hash and the one binding (script id, version, `ScriptApprovalHash` in the owner tenant), which set `PublicationVerified`, `PublishedScripts`, `PublishedContentHash` and `PublishedVersion` exactly as a verified Publication does. Every other workflow keeps the WebAuthn Publication path. `GET /api/v1/scripts/{id}/versions/{version}/run-workflow` (`workflow:execute`) answers `published` or `unpublished` with the workflow id, version and content hash. Saving or publishing a workflow named `script-run-*` through the generic routes, whatever its content, is refused (`409` `SCRIPT_RUN_WORKFLOW_RESERVED`), and a stored `script-run-*` version (for example one received by sync) is never read: the store lookups of `features/workflow` (`ResolveInherited`, `ResolveLatestInChain`, `ListInChain`, `WorkflowStore.ListWorkflows`) treat the name as not held, so the workflow list does not show it, the automation grant workflow-run route and the workflow approval route answer `404`, `GET /api/v1/workflows/{id}` and the version permission routes answer `404`, fan-out and share refuse the name (`409` `SCRIPT_RUN_WORKFLOW_RESERVED`), and composition (`loadWorkflowByName`: a `workflow`, composite or error-workflow step) refuses it. Execute takes an optional `content_hash`; a request naming another hash than the resolved version's canonical hash is `409` `CONTENT_HASH_MISMATCH`, for every workflow.

A run names the exact script version (`version`, required; it need not be the latest); a version the run tenant's library chain does not hold is `404` `VERSION_NOT_FOUND`, one no person published with a tap `409` `VERSION_NOT_PUBLISHED` (also when the engine finds it unpublished at start). It passes the one start check like every manual run; for a script of an ancestor's library the run records that ancestor as the owner tenant, so the step reads, pins and dispatches the script from that library and selects devices in the run tenant. A trigger of `script-run-<id>` pins the content hash the published script version builds at set-up (a grant-authority trigger's approval for automation is evaluated against the owner tenant: `ContentApprovalEvaluator.EvaluateWorkflow` decides a `script-run-<id>` version from its script version, through `Server.ResolveScriptRunVersion`, which shares `verifiedScriptRunVersion` with `VerifyScriptRunWorkflow`. It approves exactly when the script version's own evaluation does (`Evaluate`: the `cfgms-preapproved: automation` header and the owner's library mode) and vw is what that version builds with a person's tapped publish standing; it is denied otherwise, and when no resolver is wired. Set-up evaluates it in the trigger's tenant and each fire again in every target tenant. Only a reason that is safe and actionable reaches a set-up refusal or a script step's error (`workflow.CallerApprovalReason`): the missing header, which names the line to add in the script's comment syntax (`script.PreapprovalMissingReason`), and `no approval exists for this exact version and content`; every other reason is `not approved for automation`, its detail kept in the controller log. A grant-bound run of the built-in workflow runs its script step as a restricted step (`ScriptNode.executeRestricted`): the targets and parameter values come from the admitted run inputs, bound on a copy of the node (`bindRestrictedRunInputs`); the run-input keys are accepted only in the built-in workflow of the step's own script (the execution's workflow name is `script-run-<script id>`) and only with its `script_approval_hash`; the approver decides the script version again in the run tenant, and the step runs only a decision whose approval hash equals that pin (`checkPinnedApproval`, a constant-time compare), so a nearer library of the run tenant's chain holding the same id and version cannot run its own content; each queued command is guarded by the grant run. It creates no `RunRecord` or `JobRecord` (`run.StartScriptStep` is not taken). The grant run records the version's owner tenant (`grantFireStarter.versionOwner`, the fire plan's owner tenant) and is held to that owner's version list, so each command pins the built-in workflow of the owner's script version and its relay scope is the script version list ∪ the script basic set) and is refused at fire (`version_not_verified`) once no person's tapped publish holds or the content it builds now, owner included, is not the pin; its runs are owned by the tenant whose library holds the script. Targets and parameter values are run inputs, never content, and the run tenant never comes from an input. At start the engine refuses (`workflow.CheckRunInputs`, `400`) a `param_<name>` no parameter reads and a value that is not a literal string. A script step may read only declared inputs (`workflow.CheckRunInputSteps`, at save and at start), and the engine snapshots the admitted values it reads (`WorkflowExecution.RunInputs`, `workflow.RunInputSnapshot`, kept in the approval checkpoint): the step reads only that snapshot, never the live variables a step before it can set. `run_id` is reserved: execute refuses it as an input or variable, and only a run step sets it. Outside a grant, the step (`ScriptNode.executeRunStep`, `features/workflow/nodes/script_run_step.go`) is admitted like any published step, selects devices from the `targets` selector inside the run tenant only (a selector naming a tenant, matching no device there, or naming by `id:` a device the run tenant's matches do not hold, fails the step with nothing created), takes the literal values of declared parameters only and reads the admin DNA bindings. It then starts its run through `run.StartScriptStep` (`features/controller/run/script_step.go`): one `RunRecord` (with `workflow_execution_id` and `workflow_name`) and one `JobRecord` and queued command per device, whose metadata carries `workflow_run_id` (the run id) and `job_id`, so `GET /api/v1/runs/{id}`, its jobs and `DELETE` work for it. Parameters resolve per device through `ResolveParams` before anything is created. Each command is pinned with `WithPinStepScope` to the script version and the workflow version whose list bounds its relay scope; for the one-step workflow of the pinned script version (`isScriptRunOf`: its name, version, owner and the content hash the script version builds) the workflow side of the intersection is the script version's own list, so its relay scope is the script version list ∪ the script basic set and no workflow list is involved. A person's run now of the script's own `script-run-<id>` workflow stamps each command with that person (an account-bound principal) as the operator principal, so it is operator-origin and passes the lockdown gate of a locked-down steward (the steward gets no controller API answers). Every person's run now carries the person's signature over that run, and every steward it reaches verifies it: the execute body's `run_signature` (`features/controller/api/run_signature.go`) is required from every principal on a person channel naming a `script-run-` workflow, bound to an account or not (`personMustSignRun`, applied by `WorkflowHandler.requireRunSignature`; `400` `RUN_SIGNATURE_REQUIRED`, nothing starts; one with no account cannot sign and is refused either way) and replaces the `workflow:execute` presence tap for that request only: the requirement's `SignedRunRoutes` lists `POST /api/v1/workflows/{id}/execute`, and `signedRunExemptForRequest` (`middleware.go`) skips the presence check only on that route, for a person, when the `{id}` carries `workflow.ScriptRunWorkflowPrefix`, as the inline command route is exempt because it carries an operator signature. Every other workflow's execute and every machine principal keep their check; a tenant override that requires presence for `workflow:execute` clears the exemption, and `validateSignedRunRoutes` fails at start when a listed route is not registered. The signature is verified as the caller's over the envelope the controller rebuilds from the run (`operatorpayload.LibraryRunContent`: script id, SHA-256 of the version's bytes, interpreter, the signed values and `controller_parameters`). `script.PersonRunParameters` splits the parameters: each declared parameter with a `dna_path` or an admin DNA binding of the run tenant and no input is controller-filled (its name is signed, its value filled per device at dispatch, so a steward gets the value an unsigned run gets); the signed values are the literal inputs plus the static defaults of the rest. Its signed targets are held to the run tenant's target bound (`Server.checkTargetBound`, the bound the inline run route applies; `400` `BLAST_RADIUS_EXCEEDED`) and must each be a device of the run tenant the caller may act in (`Server.signedTargetsActable`; `400` `INVALID_RUN_SIGNATURE`), its nonce is claimed once with `cfgconfig.CreateIfAbsent` in the workflow config store, and the run's origin records it (`business.RunOrigin.RunSignature`, an additive field, with `controller_parameters`). The run step refuses the run with nothing queued when its origin carries a signature but the run is not a person's top-level run now of the script (it never drops the signature to queue the run unsigned), and unless the script version, interpreter, signed values and controller-filled names it runs are the signed ones and every device it targets is a signed target (or, for a WebAuthn proof, when no manifest lookup is configured); it then copies the signature onto each queue entry (`script.MetaPersonRunSignature`) with each signed WebAuthn target's roster manifest; a queue entry's own origin and a relay grant never carry it. Only a person's own top-level run now may carry one: an account-bound principal on a person channel (web session cookie, `cfg` CLI Bearer session or mTLS admin certificate, an allowlist); every other channel (an API key, the relay, an automation grant, a principal with no channel), a share or a fan-out is refused (`403` `RUN_SIGNATURE_NOT_ALLOWED`), and so is a trigger's run now, which keeps its `trigger:manage` tap. `POST /api/v1/operator-payload/sign/begin` with `library_run` (passkey) and `POST /api/v1/operator-payload/library-run/envelope` (`handleLibraryRunEnvelope`, for a local X.509 signature) build the envelope from the same resolution through the shared `buildSignEnvelope` (nonce, expiry; targets resolved in the run tenant only by `runTenantTargets`, as the step selects them, under the run tenant's bound), after the permission and assurance checks of `workflow:execute` the execute's gate applies (`requireRunNowPermission`). The web console signs with one passkey tap; `cfg steward run-script` signs with the person's operator signing credential, or with a passkey (`--passkey` with `--authenticator`). A trigger's run now, a schedule, an event, a grant, an API key, a run a script starts through the steward relay and any other workflow (a parent workflow's call of it included) are not stamped. A fan-out refuses a `script-run-` workflow (`409` `SCRIPT_RUN_WORKFLOW_RESERVED`), so it marks none. The step output and the execution variable `run_id` name the run. `GET`, the jobs and `DELETE` of one run also admit `workflow:read` / `workflow:execute` for a run a workflow execution started (`requireRunPermission`, `runAccess`). Mixed-version window: a controller node that predates the run step ignores `target_input` and `parameter_inputs`, finds no devices or device filter on the step and fails it with nothing queued and no run created; the run fails closed until every node runs the new version.

### Shared Workflows

A tenant makes one published version of a workflow it owns available to all of its descendants with `PUT /api/v1/workflows/{id}/share` (permission `workflow:share`, Strong with a presence tap, no API key) and withdraws it with `DELETE` on the same route (no tap). Both act in the caller's own tenant, like the workflow write routes. The share record (`workflow.WorkflowShare`: owner tenant, name, pinned version, the content hash of that version's Publication, who shared it and when) is stored in the config store namespace `workflow-shares`, one record per owner tenant and name, by `workflow.WorkflowShareStore`; nothing is cached, so every controller node sees a share or unshare on its next request. A version can be shared only when it is stored in the owner tenant and its Publication verifies there at that moment; sharing again moves the pin. `workflow.share` and `workflow.unshare` are audited under the owner tenant before the record changes, and the change is refused when the event cannot be recorded.

Name resolution (`workflow.ResolveLatestInChain` and `workflow.ListInChain` over a `workflow.LookupChain`, one walk in `storage_inherit.go`) treats the caller's ancestors below the root tenant as holders only through their share records: such an ancestor holds a name only when it shares it, and holds exactly the pinned version. The tenants at or below the caller's own tenant keep the rules above. In the caller's own tenant without `?origin=`, the tenant itself and every sharing ancestor are holders: a single holder is used, and more than one (the tenant and a sharing ancestor included) is `409` `WORKFLOW_NAME_AMBIGUOUS`, tenant first, then ancestors nearest first (the body names ancestors of the caller); the caller names which one it means with `origin`, and the tenant's own list entry then carries `origin_tenant`. An `?origin=` naming an ancestor that stores the name without sharing it, or a tenant off the chain, answers as an unknown workflow does. The list adds one read-only entry per shared workflow (`origin_tenant`, `inherited`, `shared_version`, `read_only`); the owner's own entry shows its share. A root-scoped caller, and a caller whose own tenant is the root tenant, have no ancestors and see no shares through this path; nor does a tenant whose path holds an ID the inherited lookup refuses (a realm-qualified ID), which keeps resolving names in its own store only. The root tenant is not a sharing ancestor (`Server.workflowAncestors` stops below it) and a share in the root tenant is refused with `409` `WORKFLOW_SHARE_UNAVAILABLE`: whether root-level content is offered to MSPs is not decided, so nothing crosses the root/MSP seam this way.

A run of a shared version executes in the caller's (or target) tenant, never in the owner tenant: the caller's permissions there authorize the start, and the run acts with the permission list of the version. Before it starts, the handler verifies the pinned version's Publication against the owner tenant every time, also without a script step, and checks that its content hash is the shared one; otherwise it answers `409` `SHARED_VERSION_NOT_VERIFIED`, audits a denied `workflow.run`, and starts nothing. The run then uses `WithExecutingVersionOwnedBy` with the owner tenant and a run record naming the owner tenant, the pinned version and `shared: true`, so script steps read from the owner's library, as for any inherited version. A version that calls other workflows its Publication does not bind cannot be shared or run through a share (`409` `WORKFLOW_NOT_SHAREABLE`, `callsUnbound` over `workflow.ContainsWorkflowReference`); publishing it again binds them. A version whose Publication binds them is shared only while every bound version verifies (`workflow.VerifyBoundWorkflows`, else `409` `WORKFLOW_PUBLICATION_NOT_VERIFIED`, or `503` when a bound version cannot be read), and a run through the share calls each workflow at the version its publication binds, loaded from the owner tenant (`DefinitionTenant`), never from the run tenant, even when the run tenant stores a workflow of the same name.

A descendant cannot change the owner's versions or the share: every write route and the share routes act in the caller's own tenant, and a descendant that saves a workflow of the same name creates its own workflow beside the shared one. Execution reads show a descendant only the runs it started through the share (run record `shared: true`), never runs the owner's operators started in its tenant, the owner tenant's own runs or another client's runs. After an unshare a new run is refused like an unknown workflow; a run already started continues, and it stays readable and cancellable in its run tenant's own requests while no tenant holds the name, or with `?origin=` naming the former owner. Triggers resolve workflows in their own tenant's store only and never reach a shared workflow.

### Service Orchestration and Data Sync

MSPs operate across multiple platforms that need to stay in sync. The workflow engine acts as the glue:

```
PSA / Ticketing  ◄──►  CFGMS Controller  ◄──►  Distributor / Licensing
                              │
                       ┌──────┴──────┐
                       │             │
                 Cloud Tenants   Stewards
                 (cloud cfg)    (device cfg)
```

**Examples of sync workflows:**

- **New client onboarding** — create tenant in CFGMS, provision cloud tenant, create client in PSA, set up licensing — all from one trigger
- **Device sync** — steward DNA (hardware, software) syncs to PSA asset records automatically
- **License reconciliation** — compare distributor license counts against actual cloud usage, flag discrepancies
- **Alert routing** — steward threshold breach events create tickets in PSA

Each integration is a workflow node type. Nodes can be composed into multi-step workflows that span services. Data flows between nodes, transformed as needed.

### Extensibility

The workflow engine uses a node-based architecture where each integration is a pluggable node type:

- **Service nodes** — PSA, distributor, cloud identity, endpoint management
- **Logic nodes** — conditionals, loops, filters, transforms

### Workflow Engine Capabilities

The workflow engine must support the following capabilities to fulfill its role as a serious automation platform:

- **Authoring** — visual node-based workflow builder with draft/publish lifecycle
- **Triggers** — schedule and manual runs fire today; an event trigger can be set up but no inbound route delivers events to it yet (planned separately); also chained (workflow triggers workflow)
- **Execution** — per-node retry policies, error paths, partial rollback, real-time execution trace
- **Data flow** — field mapping between service schemas, filtering, and transformation between nodes
- **Credentials** — tenant-scoped secret injection, never exposed in workflow definitions or logs
- **Debugging** — failed workflow runs retain full execution detail (inputs, outputs, and API request/response at every node) so failures can be diagnosed from history without re-execution. Successful runs retain summary-level traces. Debug depth and retention are configurable per workflow. Step-through execution with breakpoints available during development. Resume or re-run from any failed node without restarting the entire workflow
- **Testing** — sandbox execution, replay failed runs, input/output inspection per node
- **Execution history** — a run's status, step results and error are durable, not node-local: the engine writes each execution through to the `WorkflowExecutionStore` (when it is registered, after each step result, and at its terminal status), so `cfg workflow status` and `GET /api/v1/workflows/{id}/executions/{exec_id}` answer on any controller node and after a restart. Cluster-wide visibility needs the `database` storage provider. A node answers for a run it owns from its live state and for any other run from the store. History is bounded per tenant (the newest 1000 terminal executions by default). Run variables are not stored. A run left `running` by a dead node is readable but not resumed, and cancelling a run is still handled only by the node executing it; see [Storage Architecture](storage-architecture.md).
- **Versioning** — workflow version history, rollback to previous versions
- **Operability** — operators can inspect and control running executions via the `cfg` CLI: `cfg workflow list` (definitions), `cfg workflow status <exec-id> --workflow <name>` (per-execution state and current step), `cfg workflow cancel <exec-id> --workflow <name>` (cancel a running execution). See [commands reference](../administration/workflows.md#workflow-management).

### Workflow vs Cfg Summary

| | Steward Cfg | Cloud Cfg (Workflow Engine) | Imperative Workflow |
|---|---|---|---|
| **Runs on** | Steward | Controller | Controller |
| **Manages** | Local device resources | Cloud/SaaS resources | Any external operation |
| **Model** | Desired state (Get/Set) | Desired state (Get/Set) | Imperative steps |
| **Convergence** | Yes (scheduled + hooks) | Yes (scheduled; log/webhook hooks planned) | No (run once or on schedule) |
| **Example** | Firewall rule | Conditional access policy | Onboard new employee |

## Identity and Authorization

### Steward Registration

The controller is the certificate authority and identity provider for stewards. Two credential flavors support different deployment workflows:

**Perennial registration tokens**
- Generated via REST API or `cfg token create --expires=<duration>`
- Scoped to tenant/group; every token expires (15 minutes by default, longer via `--expires`)
- Survive multiple registrations (never consumed on use); rotate with `cfg token rotate` to atomically invalidate all prior tokens and issue a fresh one
- Suitable for: manual onboarding, small fleets, time-bounded provisioning

**Long-lived tenant/group registration codes**
- Durable random opaque strings stored as a join field on the tenant/group record
- On registration, the controller looks up the code and assigns the steward to the matching tenant/group
- Suitable for: RMM/GPO mass deployment where the same code is baked into deployment scripts and used by many devices
- Renaming a tenant/group does not break previously issued codes (the code is independent of the human-readable name)

**Registration flow:**

1. Admin creates a token or code on the controller (scoped to tenant/group, with optional expiry for tokens).
2. Steward presents the token/code during registration via the compile-time controller URL.
3. Controller validates the credential — perennial token: check expiry and revocation; long-lived code: look up matching record.
4. Controller runs the registration approval workflow via `RegistrationApprovalHook`. The active workflow is selected by `registration.workflow` in `controller.cfg`:
   - **`ip-trust`** (default): approves the registration when the steward's source IP is trusted for its tenant; quarantines otherwise. The first steward from any new tenant always quarantines because no IP is trusted yet. The hook is code-wired (`IPTrustApprovalHook`), not seeded as a workflow. It fails closed — a nil or erroring trust store quarantines rather than admits.
   - **`manual-review`** (production): quarantines the steward pending operator action. Sets `registration_decision: quarantine` so the steward is restricted to baseline config until promoted. Operators use `cfg registration pending` to list quarantined stewards, `cfg registration approve <id>` to promote, and `cfg registration deny <id> [--reason ...]` to reject.
   - **`auto-approve`** (deprecated): approves every valid registration unconditionally. Dev/test environments only — a startup warning is logged. Replaces the legacy `DefaultApprovalHook`.
   - Custom workflows can implement arbitrary policy (e.g., approve `tenant=lab` registrations, reject everything else). A custom workflow runs under the permission list of its stored version (see [Workflow version permissions](#workflow-version-permissions)): until a person sets one, it runs only script steps and control flow.
5. On approval (`approve`): controller generates the steward ID and signs the steward-submitted CSR into an mTLS client certificate scoped to the steward's tenant/group identity (HTTP 200 with full cert bundle). The steward generated its own keypair locally before registering and submitted only the public half as a CSR (`csr_pem`) — the controller never generates or sees a private key for this credential (Issue #3780). The controller also persists this tenant assignment to the durable `device_tenant` mapping — see [Durable Device-Tenant Mapping](#durable-device-tenant-mapping-issue-3324).
   On quarantine (`quarantine`): controller returns HTTP 202 with a `pending_id` and no certificates. The pending entry — including the submitted `csr_pem`, signed later at claim time — is written to the durable `PendingRegistrationStore` (SQLite by default, PostgreSQL at production scale). The steward polls `GET /api/v1/registration/status/{pending_id}` with its registration token as a Bearer credential until the operator acts. Operators use `cfg registration approve <pending-id>` or `cfg registration deny <pending-id>`.
   On rejection (`reject`): HTTP 403 is returned; registration is denied.
6. **Sign-on-claim (quarantine path):** When the operator approves an entry and the steward polls again, the controller signs the steward-submitted CSR in memory for that single response, marks the entry as `claimed`, and returns the full cert bundle in HTTP 200. A subsequent poll on an already-claimed entry returns HTTP 410 Gone — the cert is never re-issued. The controller never generates or sees a private key for this credential.
7. Controller distributes the CA cert, signing cert, and connection details.
8. Steward is now a trusted member of the fleet and stores its cert for subsequent startups.

**Registration status endpoint (Issue #1696):**

`GET /api/v1/registration/status/{pending_id}` — authenticated with `Authorization: Bearer <regToken>`.

| Response | Meaning |
|----------|---------|
| HTTP 200 `{"status":"pending"}` | Operator has not yet acted |
| HTTP 200 `{"status":"claimed", "client_cert":..., ...}` | Approved and cert issued — steward should connect now |
| HTTP 410 Gone | Already claimed (duplicate poll) — stop polling |
| HTTP 200 `{"status":"denied"}` | Operator denied — steward should exit or re-register |
| HTTP 200 `{"status":"expired"}` | Entry expired before operator acted — steward should re-register |
| HTTP 409 | The device is held by another steward of the tenant, or the entry names a steward that is revoked or deregistered. No certificate is handed out and the entry stays `claimed`. The device of a deregistered steward can register again with another token, or with a new device key; the device of a revoked steward needs a new device key |
| HTTP 403 | Token tenant ≠ entry tenant (tenant isolation) |
| HTTP 401 | Invalid or missing Bearer token |

**Configuring the registration workflow (`controller.cfg`):**

```yaml
registration:
  workflow: ip-trust       # or: manual-review, auto-approve (default: ip-trust)
  # trusted_proxies lists CIDR ranges of reverse proxies trusted to set
  # X-Forwarded-For. Empty (default) means X-Forwarded-For is never trusted.
  trusted_proxies:
    - "10.0.0.0/8"
```

| Value | Behavior |
|---|---|
| `ip-trust` (default) | Approves the registration when the source IP is trusted for the tenant; quarantines otherwise. Code-wired (`IPTrustApprovalHook`) — no workflow is seeded. Fails closed on a missing or erroring trust store. |
| `manual-review` | Quarantines every new steward pending operator action. Seeds a built-in workflow with `Variables: {registration_decision: quarantine}`. Use `cfg registration pending` / `approve` / `deny` to manage the queue. |
| `auto-approve` (deprecated) | Approves all valid registrations immediately. Dev/test environments only — a startup deprecation warning is logged. |

If `registration.workflow` is omitted, the controller defaults to `ip-trust`. The `CFGMS_REGISTRATION_WORKFLOW` environment variable overrides the config-file value (used by test environments to opt into `auto-approve`).

**X-Forwarded-For spoofing protection:** The controller derives the steward's source IP for the IP-trust decision and anonymous-download budgets from the TCP peer address (`r.RemoteAddr`). It honors `X-Forwarded-For` **only** when the TCP peer falls within a `trusted_proxies` CIDR range, then walks all header fields and comma-separated hops from right to left to select the first untrusted address. A malformed chain falls back to the TCP peer. With `trusted_proxies` empty (the default), `X-Forwarded-For` is always ignored. Configure every trusted hop and require the edge to append its observed upstream address or replace client-supplied headers; forwarding an unmodified client header defeats any origin-address scheme.

**Managing pending registrations with `cfg registration`:**

When using `manual-review`, quarantined stewards accumulate in the controller's durable pending queue until approved or denied. Use the `cfg registration` CLI commands to manage them:

```bash
# List all quarantined stewards awaiting approval (shows SOURCE_IP and RDNS columns)
cfg registration pending

# Approve a steward (promotes from quarantined → registered)
cfg registration approve <steward-id>

# Deny a steward (removes from queue; steward must re-register to retry)
cfg registration deny <steward-id> --reason "Unauthorized deployment"

# Approve all pending registrations in one call
cfg registration approve-all

# Approve only pending entries whose source IP is in a given CIDR range
cfg registration approve-by-cidr 10.0.0.0/8

# Add a pre-seeded trusted CIDR range for a tenant (ip-trust workflow)
cfg registration ip-trust add 10.0.0.0/8 --tenant-id acme-corp

# Revoke a trusted CIDR range for a tenant
cfg registration ip-trust revoke 10.0.0.0/8 --tenant-id acme-corp
```

| Command | HTTP call | Effect |
|---|---|---|
| `cfg registration pending` | `GET /api/v1/registration/pending` | Lists quarantined stewards of the caller's tenant and its descendant tenants (all tenants for a root caller) with SOURCE_IP and RDNS |
| `cfg registration approve <id>` | `POST /api/v1/registration/{id}/approve` | Promotes steward status to `registered` |
| `cfg registration deny <id>` | `POST /api/v1/registration/{id}/deny` | Removes steward from pending queue |
| `cfg registration approve-all` | `POST /api/v1/registration/approve-all` | Approves all pending registrations in the caller's tenant scope; prints count approved |
| _(web registration console only)_ | `GET /api/v1/registration/approve-by-cidr/preview?cidr=<cidr>` | Read-only dry run: returns the count, pending IDs, and source IPs that `approve-by-cidr` would approve. Mutates nothing |
| `cfg registration approve-by-cidr <cidr>` | `POST /api/v1/registration/approve-by-cidr` | Approves pending entries in the caller's tenant scope whose source IP falls in the CIDR. Requires a user-presence step-up (below) |
| `cfg registration ip-trust add <cidr>` | `POST /api/v1/registration/ip-trust` | Adds a pre-seeded trusted CIDR for `--tenant-id` |
| `cfg registration ip-trust revoke <cidr>` | `DELETE /api/v1/registration/ip-trust/{tenant_id}/{cidr}` | Revokes a trusted CIDR for `--tenant-id` |

Required API key permissions: `registration:list-pending` for `pending` and for the approve-by-CIDR preview; `registration:approve` for individual approval and `approve-all`; `registration:approve-by-cidr` for `approve-by-cidr`; `registration:deny` for denial; `registration:manage-ip-trust` for ip-trust subcommands.

**Tenant scoping of bulk approval.** `approve-all` and `approve-by-cidr` — and the preview — resolve their target set through `ListPending(ctx, callerTenantID)`, so a caller whose principal carries a tenant (API key or non-root account) can only approve pending entries belonging to that tenant. A caller with no tenant on its principal (a root-scope account, including the one an admin bundle is bound to) retains fleet-wide reach. Entries outside the caller's scope are never listed, previewed, or mutated.

**Presence step-up on `approve-by-cidr`.** `registration:approve-by-cidr` carries `RequireUserPresence: true` (ADR-021 Decision 4): `AssuranceStrong` alone is not enough, and the request must also carry a fresh, single-use `X-Presence-Token` obtained from `POST /api/v1/webauthn/presence/begin` → `/finish`. Without one the call returns `401` with `WWW-Authenticate: CFGMS-StepUp realm="cfgms", required="strong", presence="required"`. Rationale: one call admits every pending steward in an IP range, and RFC1918 ranges collide across tenants, so the match set is a trust-boundary decision. The preview endpoint is deliberately *not* presence-gated — an operator inspects the exact match set first, then spends one gesture on the mutation. The web console blocks the mutating call until the preview has been shown and confirmed.

The `pending` output includes a `SOURCE_IP` column showing the steward's source IP at registration time, and an `RDNS` column populated by a best-effort reverse DNS lookup at display time (shows `-` on failure or timeout).

The `approve-by-cidr` command performs IP containment filtering on the controller using `net.ParseCIDR` + `ipNet.Contains` — the CIDR is not delegated to the database. All approved entries are updated atomically per-entry; partial approval (some entries approved, others skipped) is the expected outcome.

The pending queue is backed by the durable `PendingRegistrationStore` (SQLite by default, PostgreSQL at production scale) and survives controller restarts.

### RBAC

All API operations are governed by role-based access control:

- **Permissions** — fine-grained actions (e.g., `steward:list`, `steward:write-config`)
- **Roles** — groups of permissions (e.g., `admin`, `operator`, `viewer`)
- **Subjects** — users or API keys assigned to roles
- **Tenant scoping** — permissions are scoped to tenant path; an MSP admin sees all descendants, a client admin sees only their subtree
- **Zero-trust evaluation** — every request is evaluated against the policy engine

#### Cache Invalidation

The RBAC and zero-trust policy subsystems maintain a two-tier authorization cache (L1 in-memory, L2 warm store). When a role is revoked or a zero-trust policy is deactivated or retired, all cache layers are invalidated **synchronously** before the write returns. Stale cached grants cannot outlive the policy change that revoked them.

If a cache invalidation call fails transiently (e.g., transient error), the operation is still recorded in the audit log with `cache_invalidation_failed=true`. In that scenario, the worst-case stale window is bounded by cache TTLs: **up to 5 minutes** for L1 + **up to 10 minutes** for L2 (L2 TTL is typically 2× L1). Under normal operation (invalidation succeeds) the stale window is zero.

### API Authentication

Four authentication mechanisms, used for different purposes.

**Admin mTLS bundle (primary operator path)**
- Single-file YAML containing admin cert + key + CA inline
- Generated on `--init` and written to a platform-default path; the issued certificate is bound to an administrator account in the same operation (see [mTLS Admin Certificate Principal Resolution](#mtls-admin-certificate-principal-resolution)):
  - Linux/macOS: `/etc/cfgms/admin.bundle.yaml`
  - Windows: `%ProgramData%\cfgms\admin.bundle.yaml`
- The `cfg` CLI bundle lookup takes the bundle named by `--bundle <path>` flag, else by the `CFGMS_ADMIN_BUNDLE` env, as its only candidate and fails when that file is missing. With no bundle named it auto-discovers via: `~/.config/cfgms/admin.bundle.yaml` → system path
- `cfgms-controller bootstrap-admin` manages bundles. It runs on the controller host, reads the controller config and the CA directly, and opens the same secret store the controller service uses (`CFGMS_SECRETS_KEY_FILE`, and `CFGMS_SECRETS_REPO_PATH` where set, must be in its environment):
  - Issue named bundles per operator (`bootstrap-admin --name <op> --output <path>`); `<op>` is also the administrator account username (3–64 characters)
  - Regenerate the system bundle (`bootstrap-admin --regenerate`); the new certificate is bound to the existing `cfgms-admin` account, and the old certificate stays valid until it is revoked
  - List issued bundles (`bootstrap-admin --list`)
  - Revoke by serial (`bootstrap-admin --revoke <serial>`)

**CLI session (operator CLI after sign-in)**
- Opaque token bound to a device key; accepted only as `Authorization: DPoP <token>` with a proof from that key on every request, never as a bearer value
- Mechanics in [Admin Session Model](#admin-session-model)

**API keys (programmatic access)**
- Stored encrypted, used for service-to-service integration and scripted automation
- Scoped to specific permissions via RBAC

**Registration tokens (steward bootstrap only)**
- Scoped, expirable tokens for the steward registration flow described in [Steward Registration](#steward-registration)
- Not usable for general API authentication after bootstrap

### mTLS Admin Certificate Principal Resolution

An admin mTLS certificate authenticates and confers nothing on its own (ADR-025 Amendment 3). When an admin-marked certificate passes chain verification and the revocation check, the controller resolves the authenticating principal from the account the certificate's serial is bound to. Authority comes only from that account.

**Bootstrap binds.** `--init` (the first-boot system bundle), `bootstrap-admin --name`, `bootstrap-admin --name --root-scoped` and `bootstrap-admin --regenerate` each create the administrator account (or reuse it, for `--regenerate`) and bind the issued serial to it in one write to the controller's secret store, before the bundle is written. The account is root-scope (ADR-025 Amendment 7): `cfgms-admin` for the system bundle, the `--name` value for an operator bundle. `--root-scoped` additionally stamps the root-scope marker on the certificate. If the store cannot be opened or the write fails, no bundle is written and the just-issued certificate is revoked. An existing account is reused only when it is an enabled root-scope account; bootstrap does not widen a tenant-scoped account or bind to a disabled one.

**Account-bound path:** If the certificate's serial appears in a `CertBindings` entry on a non-disabled account, the principal derives its `ID`, `TenantID`, `GlobalScope`, and `Permissions` from that account. `Principal.ID` is always the account's ID — never the certificate CommonName — so the audit trail and RBAC subject identity are the same value on every surface. `RootScoped` is read exclusively from the certificate's explicit extension (`cert.HasRootScopeMarker`), never derived from the account (ADR-025 A2.1/A2.2). A certificate carrying the root-scope marker but bound to a tenant-scoped account produces `RootScoped == true` with a non-empty `TenantID`; the marker is therefore inert, because `authorizeTenantAccess` only consults it when `TenantID == ""`. A principal resolved from an account is `AccountBound`, so for a root-scope account `GlobalScope` itself decides whether the Decision 1 root<->MSP crossing boundary applies (ADR-025 Amendment 5), whether or not the certificate carries the marker.

**Root binding (ADR-025 Amendment 7):** a root-scope account's principal carries the deployment's root tenant as `TenantID` and root `TenantScope` from its explicit flag. An empty tenant is never root: a principal with neither a root flag nor a tenant is refused.

**Fail-closed paths:** A certificate bound to a disabled account is rejected (HTTP 401). Disabling or deleting the bound account therefore renders its certificates inert without reaching the CA. A store error during account lookup is also rejected — an outage must not be read as "no binding".

**Unbound certificates confer nothing (ADR-025 Amendment 3).** An admin-marked certificate with no bound account authenticates, and its principal holds nothing: a non-nil empty `Permissions`, `ImplicitAdmin: false`, `GlobalScope: false`, an empty `TenantID`. Every permission check fails closed, and the edge answers the request with `403 ADMIN_CERT_UNBOUND`, whose message states that the certificate is not bound to an account and names the local `bootstrap-admin` recovery path, with no other detail. There is no standing fallback to implicit root: a stale certificate issued before binding existed, or one whose account was deleted, authenticates and does nothing. Each such authentication emits the `admin.unbound_cert_denied` event (`auth_path: "mtls-unbound"`, certificate serial and CN). Revocation remains authoritative and is checked before the account lookup.

**Recovery is local.** A deployment that has lost its accounts runs `bootstrap-admin` on the controller host (`--regenerate` recreates the `cfgms-admin` account and binds a new system bundle; `--name` creates a named account). That needs shell access to the controller and no network authentication, which a remote holder of a stale bundle does not have. Existing certificates issued before binding existed stop working until rebound or reissued; there is no compatibility shim.

**Binding is removed only together with the certificate.** A *bound* to *unbound* transition leaves a certificate that is inert but still valid at the CA, which is not what an unbind or a deprovisioning asks for, so the API paths below revoke first or refuse rather than leave it. Three API paths can reach that transition, and each is closed rather than cascaded. This list is the complete set: every write path that rebuilds an account record must appear here, because `persistAccount` rebuilds the account metadata from the record it is handed and writes `cert_bindings` only when the slice is non-empty, so a write path that drops the field silently unbinds every certificate on the account.

- `POST /api/v1/accounts/{username}/certs/revoke/{serial}` revokes the certificate through `pkg/cert` *before* dropping the binding, and refuses the request with `503 CERT_MANAGER_UNAVAILABLE` when no certificate manager is configured — an unbind that cannot revoke is refused, not completed as a partial success.
- `DELETE /api/v1/accounts/{username}` refuses with `409 CERT_BINDINGS_PRESENT` while the account still has bindings. Deprovisioning is revoke-then-delete; the certificate is invalid before the account record that scoped it disappears.
- `POST /api/v1/accounts` on an existing username (reset/upsert) **carries the bindings forward** onto the rebuilt record. It is not refused the way a delete is: a reset is the takeover-containment operation — re-provision to zero authenticators, terminate live sessions — so refusing it while bindings exist would block containment on precisely the most privileged accounts. A reset keeps the account record and its ID, so the record that scopes each binding survives the write; carrying the slice forward closes the transition without weakening containment. A reset that also moves the account's scope moves its bindings with it, and the destination scope is bounded by the caller's own subtree (`isWithinTenantScope`), so no reset can widen a certificate beyond the authority of the admin issuing it.

`PUT /api/v1/accounts/{username}` and the WebAuthn, passkey-login and elevation write paths copy the whole account record before persisting, so they carry bindings forward structurally and are not separate transitions.

**The identity pin.** An operator authenticating with a certificate bound to `account-foo` is identified as `account-foo` on every request — direct mTLS and CLI sessions alike. `handleSessionCreate` mints the CLI session under the cert principal, so the session's `PrincipalID` is that same account ID, and the CLI session path re-reads the account record by it. The certificate's CommonName is never the acting identity on any surface, and no caller-supplied string can be substituted for the account ID.

**What authorizes a request is the account record, not a role assignment.** `requirePermission` → `hasPermission` consults `Principal.Permissions` only, and `Permissions` is populated exclusively from the authenticated account's `Permissions` field (all three branches: mTLS cert, CLI session, web cookie). Root-scope accounts carry `ImplicitAdmin` instead and hold every permission. **RBAC subject-role assignments (`POST /api/v1/rbac/subjects/{id}/roles`) are stored and readable, but no request path resolves them into effective permissions** — every `rbacService` call site in `features/controller/api` is CRUD or read, and `handleAssignSubjectRole` writes to the RBAC store without touching the account record.

Two operational consequences follow, and both cut against the operator's expectation:

- **Granting a role does not grant API or web access.** The permission must be present on the account record (`account.Permissions`) for any surface to honour it.
- **Revoking a role assignment does not revoke access.** This is the direction that matters for containment: a grant already written to `account.Permissions` keeps authorizing after the role assignment is removed. Removing a permission from the account record — or disabling the account, which is rejected at authentication on every surface — is what actually revokes it.

Subject-role assignments are role modelling. `account.Permissions` is the enforced grant set on every surface; `requirePermission` in `features/controller/api/middleware.go` checks it directly. The subject of an account is marked (`rbac.MarkAccountSubject`), and the RBAC manager's `CheckPermission`, `GetSubjectPermissions` and `GetEffectivePermissions` answer no permission for it, whatever its roles hold.

**Every account has an RBAC subject** with the account ID (`features/controller/api/handlers_rbac_subjects.go`). The subject is stored before a new account record and removed after a deleted one (an account that the host's setup tools write directly gets it at the next controller start or when a subject route addresses it). Its tenant is the account's tenant; a tenant move removes the old tenant's role assignments before the account record is written. At controller start, stored accounts without a subject get one, a subject in another tenant than its account is moved, and a subject a deleted account left behind is removed; this gives no role. On the subject routes the account record decides the tenant, both for the caller's scope check and for the subject, which is repaired before it is served; a tenant move that removes role assignments is audited as `account.roles_removed`. Each node loads RBAC records into memory once, at start, so the subject routes reload the subject, its assignments and the roles they name from the durable store on each request, and refuse when it cannot be read. Permission checks and the role names of the account list use the node's memory.

When a role *is* assigned, the subject ID must be the account ID returned by `GET /api/v1/accounts/{username}` — never the certificate's CN field. A CN string is not an account ID and has no subject of its own, so the subject routes answer `404` for it.

See `features/controller/api/middleware.go` (`extractAdminPrincipal`, `authenticationMiddleware`, `requirePermission`, `hasPermission`, `emitUnboundAdminCertDenied`) for the implementation; `features/controller/initialization/admin_bundle.go` (`BindAdminCertificate`) for the bootstrap side. `features/controller/api/account_rbac_integration_test.go` asserts both properties above end-to-end (Issue #3583): the identity pin, and that a role carrying `config:list` assigned to the account's own subject ID leaves a `config:list`-gated request denied.

### Admin Session Model

The zero-standing-privilege session model (ADR-014) eliminates long-lived admin credentials: a human admin authenticates once with a short-lived mTLS certificate, receives a rolling session token bound to a device key, and the token automatically expires if unused.

For the operator-facing CLI workflow (first connect, reconnect, session status, disconnect), see the [cfg Operator Guide](../deployment/cfg-operator-guide.md). This section documents the server-side mechanics.

**Session lifecycle:**

1. `POST /api/v1/sessions` — admin mTLS and a DPoP proof in the `DPoP` header; returns `{session_id, token, issued_at, idle_ttl, absolute_expiry}` (HTTP 201). The session is bound to the proof's key. A request without a proof is refused with `401 INVALID_DPOP_PROOF` and `WWW-Authenticate: DPoP algs="ES384 ES256"` (the configured `session_key_algorithms`). The token is a 43-char base64url string (32 random bytes from `crypto/rand`, 256 bits of entropy). The `cfg connect` command drives this call.
2. Every authenticated request carrying `Authorization: DPoP <session-token>` and a `DPoP` proof from the session's key resets the idle TTL and returns a refreshed token in the `X-Session-Token` response header. The refreshed token stays bound to the same key. The client replaces its stored token with the refreshed value on each response. The `cfg` CLI handles token rotation transparently — each subcommand that makes an API call automatically updates the stored token.
3. `DELETE /api/v1/sessions/{id}` — revokes immediately; callable with a valid session token (with its proof) or an admin mTLS cert. The `cfg disconnect` command drives this call.

**Device-bound sessions (ADR-014 Amendment 1).** Every CLI session is bound to a device key, and the controller refuses a `cfg` session that has none. The same holds for `POST /api/v1/cli-login/lodge`: the session minted at approval is bound to the lodging key, and `POST /api/v1/cli-login/{id}/collect` hands the token out only with a proof from that key (any other collect gets the `404 REQUEST_NOT_FOUND` of a wrong verifier).

- **Scheme.** A CLI session token is accepted only as `Authorization: DPoP <token>` with a proof on every request. The token under `Authorization: Bearer` is refused.
- **Where each check runs.** The authentication middleware (`features/controller/api/session_proof.go`) verifies the proof's signature, method, URL, host, token hash and age. The session manager (`pkg/session`) compares the proof's key with the session's and spends the proof's one-time ID, before any state change. The host is a name that the public API certificate covers or the host of `external_url`.
- **Renewal.** A renewed token and a rotated web cookie keep the key. The prior token, valid during the grace window, also needs a proof.
- **Refusals.** A missing proof, a proof from another key, a stale or reused proof, and the token under `Bearer` all get the `401 INVALID_SESSION_TOKEN` of an unknown token. The response does not say which check failed.
- **Sessions without a key.** A CLI session with no key is refused the same way; the operator signs in again.
- **Web channel.** A passkey login whose credential is a software authenticator (what `cfg --authenticator` uses) must carry a proof at `POST /api/v1/web/passkey/login/finish` (otherwise `401 INVALID_DPOP_PROOF`). Its web session is bound, and every request with its cookie, and its logout, needs a proof. A web session of a software authenticator that has no key is refused with `401 INVALID_SESSION_TOKEN` on every request. Browser sessions (any other passkey) are not bound and are used as a cookie alone; a browser never sends a proof.
- **Not covered.** API keys, the admin mTLS bundle and steward credentials do not use proofs. The session token is opaque; the proof is a separate value on each request.

**Token lifecycle parameters (ADR-014 ratified defaults):**

| Parameter | Default | Description |
|---|---|---|
| Idle TTL | 15 minutes | Session expires if no request is made within this window |
| Absolute cap | 8 hours | Hard ceiling from original connect, regardless of activity |
| Grace window | 30 seconds | Prior token remains valid this long after a renewal (tolerates racing requests from a stateless CLI) |

**Rolling-token model:** On each successful request, the controller generates a fresh token (current token → new token, old token moves to grace slot). Concurrent requests carrying the prior token and a proof during the grace window are accepted without triggering a second rotation. After the grace window, the prior token is rejected (HTTP 401).

**Security properties:**
- The controller stores only SHA-256(token) — raw token values are never persisted or logged.
- Token values are sanitized from all log output via `logging.SanitizeLogValue()`.
- Session-token principals carry `IsAdmin=true` with the same tenant scope as the originating mTLS cert (typically empty for admin certs, meaning no tenant restriction).
- Session tokens are length-distinguishable from API keys: session tokens are 43 chars (base64url without padding), API keys are 44 chars (base64url with padding). The middleware uses this length difference to route auth correctly.
- Session durability follows `storage.sqlite_path`: when SQLite is configured, sessions survive a controller restart and the `cfg` CLI can reconnect without re-authenticating; when SQLite is absent, an in-memory store is used and sessions are lost on restart. The store selection happens at bootstrap (`initializeSessionStore`, story #2774) using the same config signal as the upgrade-store and tag-store fallback paths.
- The `cfg` CLI stores the session token in the OS-native secret store (Windows Credential Manager, macOS Keychain, Linux Secret Service or kernel keyring) — never in a file on disk. The encrypted admin bundle stored alongside it is machine-bound and cannot be reused from another machine.

### Automation Grants and Pre-Approved Content (ADR-036)

[ADR-036](decisions/036-scoped-automation-grants-and-pre-approved-content.md) is the decision record; the [automation grants security guide](../security/automation-grants.md) holds the threat model and residual risks. This section describes what the controller does today.

Content (a library script or a workflow version) needs a per-action human tap to run unless it is pre-approved. An **automation grant** is the one machine principal that may run pre-approved content with no human present. Every route a grant can reach is listed in the [REST API guide](../api/rest-api.md#automation-grants-and-approvals).

**Wiring status.** The controller composition root (`features/controller/server/server.go`) installs the grant store (`SetAutomationGrantStore`), the content-approval store and library modes when the controller has a config store (`wireHTTPConfigNamespaceStores`); without one the grant and approval routes answer `503` and the approval checks fail closed. It passes the content-approval approver (`AutomationScriptApprover()`) to the workflow executor, so a script step of a grant-started workflow is evaluated against the run tenant's approvals. A missing approval store, script library or tenant manager makes the approver deny, so a script step fails closed. The tenant script library is written only by the publish routes (see below), so a tenant has library scripts to run once an operator has published one.

#### How scripts enter the library

A script version enters a tenant's library through `POST /api/v1/scripts` or `POST /api/v1/scripts/{id}/versions` ([REST API guide](../api/rest-api.md#script-publication)). Both take the caller's own tenant (a root-scoped caller writes the root library only), never a tenant named in the request, and both end in the one server-side library writer, `(*TenantScriptRepository).Publish`, which is the only code that writes the library. `cfg script publish` and the web scripts view each publish a version, through `POST /api/v1/scripts/{id}/versions`. A library run takes only a detached signature stored with the version as its signature, so a PowerShell file signed only with Authenticode counts as unsigned.

- **Permission and tap.** `script:publish` at strong assurance with a presence tap on every call; no default role holds it. Only a human channel (web cookie, `cfg` bearer, mTLS) may publish; an API key or a grant principal is refused.
- **What is stored.** One immutable version: the content, the metadata and, optionally, the detached signature from `cfg script sign`. The controller computes the content hash. A signature is verified against its own public key only; trust in that key is not checked at publish.
- **Order.** The request is validated, then the `script.publish` audit event (high severity) is stored in the audit store, then the version is stored. If the event cannot be stored nothing is stored (`AUDIT_UNAVAILABLE`). The store writes the version only if it is absent, so when several controller nodes publish the same version one wins; a store that cannot make that write atomic answers `503`. Once the event is written the store runs detached from the request, so a client that disconnects does not stop it. A follow-up `script.publish` event always carries the detail `outcome`: result `failure` with the response status means this request stored nothing (the version write failed and nothing was stored, or a different version won the race and the answer is `409`); result `success` with `already_stored` means a concurrent identical publish stored the version (`200`, `created: false`, or `500` `PUBLISH_INCOMPLETE` when the publish then fails after the store). A version write that returned an error but did land is found by reading the version back and completes the publish (`201`, no follow-up event). When that read also fails the controller cannot tell whether the write landed: it answers `500` `PUBLISH_OUTCOME_UNKNOWN` (`script.ErrPublishOutcomeUnknown`) and writes no follow-up event, and repeating the identical publish settles it (`201` when nothing was stored, `200` with `created: false` when it was). A failure after this request stored the version (moving `latest` or reading it back) writes no follow-up event, because the first event is true, and answers `500` `PUBLISH_INCOMPLETE` (`script.ErrPublishIncomplete`); `latest` may not have moved, and repeating the identical publish finishes it. Follow-up events are best effort. The library is the record of whether a version exists: check a lone success event against it.
- **Versions.** Re-publishing an already stored version with identical content is a no-op (`200`, no event); different content under an existing version is `409`. A lower version can be added after a higher one, and the `latest` pointer moves only forward.
- **No approval.** Publishing approves nothing. The content-approval evaluator and the library mode below decide whether a version may run under a grant, and the steward still verifies the signature against its own trusted keys. A child tenant's script with the same id shadows a parent's for a grant run in that child tenant, because a run resolves through the run tenant first.

#### Principal type

- A grant is created at one tenant with a presence tap (`automation-grant:create`, strong assurance) and has an optional end date with no maximum; without one it lasts until it is revoked. The credential is `cfgag_<id>_<secret>`, returned once in the create response; the controller keeps the grant record in the config store and only the SHA-256 of the secret in the secrets provider.
- The credential is accepted only as `Authorization: Bearer`. A request that also carries `X-API-Key` is refused with `400`. Failed attempts are throttled per source address.
- The principal has channel `automation_grant`, machine assurance, no permissions, never root scope and never implicit admin. Its tenant is the grant tenant. It cannot reach any permission that requires presence.
- Nothing is cached. Every call re-reads the grant, so a revocation, or the end date of a grant that has one, takes effect on the next call. Revoking needs strong assurance but no tap, because it only removes power. Revoke is audited before it is applied and ends every open run of the grant.
- Both changes are audited. Create removes the new grant again and never returns the credential if its audit event cannot be recorded; revoke records its audit event first and leaves the grant unchanged if it cannot.

#### Run binding

A grant can act only inside a run. `POST /api/v1/automation/runs` opens a run for one tenant and one triggering event (`tenant_id`, `event_ref`, `event_source`).

- The declared tenant must be the grant tenant or a descendant of it. The controller cannot verify the external event; it only checks the declaration against the grant subtree.
- The event `(grant, event_source, event_ref)` is bound to its first tenant. A later begin for the same event on another tenant is refused with `409`.
- A grant has at most 5 open runs (`429`) and at most 20 begin attempts per minute, counted whether accepted or refused (`429`). A run lasts at most one hour and can be ended earlier with `POST /api/v1/automation/runs/{run_id}/end`.
- Every later call names the run in the URL path only. The binding wrapper loads the run, requires it to belong to the calling grant and to be open, re-reads the grant, refuses a request whose query or JSON body names a tenant other than the run tenant, and replaces the principal with a copy confined to the run tenant. Every refusal is a uniform `403`.
- A device is in scope only when its own tenant is exactly the run tenant. A descendant, ancestor or sibling tenant is refused, not narrowed.

#### Route allowlist

A router-level guard refuses a grant principal with `403` unless the matched route template and method are in a closed table. A route joins the table only by registering through the automation route helper; a path prefix never admits a route. The table holds: begin and end of a run, three reads (`stewards`, `stewards/{id}` and `stewards/{id}/dna`), the script list and script start routes, and the workflow start, execution list and execution read routes. Reads of executions are limited to those the run itself started. A script is never returned as text by any grant route. Everything else, including config push, service control, terminal and every human run or execute route, stays human-only.

#### Evaluator order

The evaluator decides whether one exact resolved version may run for the run tenant. It is side-effect free and fails closed: every infrastructure failure is a denied decision, and a caller must not run on a denied decision or an error. The mode, approvals and trusted keys are those of the **owner** tenant, the tenant whose library holds the content.

Scripts:

1. The stored content hash is recomputed from the content; a mismatch is denied.
2. A version's permission list does not decide whether it may run: what a run of it may do through the API is its list, decided at dispatch (Script version permissions).
3. The owner's library mode is read.
4. The header declaration `cfgms-preapproved: automation` must be present in the leading comment block. A malformed `cfgms-` header line is denied. A script without the declaration is pending and no approval can change that; it is required in every mode.
5. By mode: `comment` approves on the declaration. `approve` approves only on an approval record bound to the approval hash. `signed` approves a signature that verifies under the owner's effective trusted keys and, when the run tenant has trusted keys of its own, under those too; a version with no signature, or an owner with no trusted keys, falls back to `approve`; a signature that is present and does not verify is denied.

Workflows:

1. The canonical content hash is recomputed.
2. A stored publication must verify (see [workflow publication](#workflow-publication)); a publication that does not verify is denied, never a fallback.
3. The version must carry `preapproved_for_automation` in every mode; otherwise it is pending.
4. A verified publication approves in every mode. An unpublished version follows the owner's workflow library mode (`comment`, `approve`, `signed`) as for scripts.

The default mode of each library is `signed`. The mode is per tenant and per kind (script or workflow) and is set only through `PUT /api/v1/automation/libraries/{kind}/mode` for the caller's own tenant, with a presence tap and an audit event written first. There is no parent floor: a tenant sets the mode of its own library.

#### Approvals and pending change handling

An approval is a record bound to the approval hash of one exact version (script: owner tenant, content, shell, timeout and parameters; workflow: owner tenant, name, version and canonical hash). It never carries to another version. Approve takes a presence tap, withdrawal takes strong assurance and no tap, and both are audited before they change anything. Only a human channel can approve or withdraw; a grant principal never can.

When a script that was approved earlier has a new version evaluated under `approve` mode, the run is refused with `409` (`APPROVAL_PENDING`) and the controller records one pending change for the owner tenant and emails the owner tenant's administrators. The notice carries identifiers and the two approval hashes, never script text; the unified diff against the previously approved version is shown only to an administrator of the owner tenant in `GET /api/v1/automation/approvals/scripts/pending`. At most 10 pending changes per owner tenant and hour are recorded and mailed; the first change beyond that sends one summary notice, and later ones are refused without a notice. A refused run never falls back to an older approved version. A first approval of a script is not a change and records nothing; a workflow that awaits approval is refused without a pending record.

#### Script and workflow runs

- **Script list** (`GET .../runs/{run_id}/scripts`): the scripts of the run tenant's library chain with the evaluator's state. A grant does not start a script through its run (Epic #6900: one way in); a library script runs as a step of a workflow the grant starts, whose queued command carries the owner tenant, version and approval hash and a guard reference to the run and grant, checked at dequeue and again before dispatch.
- **Workflow run** (`POST .../runs/{run_id}/workflows/{name}`): the version is required (there is no latest), resolved through the same chain, evaluated, and started only through the restricted engine entry point. Inputs must be declared by the workflow and are bounded in count and size.

#### Grant-bound workflow runs

A workflow started by a grant is a grant-bound run. What it may do is what any other run of the same version may do: the permission list of the workflow version it runs plus the script basic set. The engine checks every step, nested bodies included, against that list before the first step starts and again as each step is dispatched, exactly as for a scheduled run or a run now. A step the list does not allow refuses the run with nothing started (`403` `STEP_NOT_PERMITTED` on the grant route); a version no person set a list on is received and runs script steps and control flow only. The grant decides only what it may trigger (an approved workflow hash) and where (the run tenant), never what the run may do. The grant's own direct API actions are not widened.

A run calls each workflow at the version its publication binds (`Publication.WorkflowBindings`, signed in the publish ceremony). The one start check (`runStartContent`) holds every start to it. A start that runs only the version it names (a trigger's fire or run now, a start under an automation grant, a run of a share's pinned version, and a start a trigger's run asks through the relay) of a version that calls other workflows (a `workflow`, `error_workflow` or `composite` step, or a workflow-level error workflow, at any depth) its Publication does not bind is refused `calls_other_workflows` (`409` `WORKFLOW_CALLS_OTHER_WORKFLOWS` on the grant route, `WORKFLOW_NOT_SHAREABLE` through a share): a draft, or a version published before publications bound their calls; publishing it again binds them. Every start of a version whose Publication binds the workflows it calls, a person's included, runs `boundCallsRefusal`: `workflow.VerifyBoundWorkflows` loads each bound version exactly (name and version) from the tenant that owns the calling version, requires its canonical content hash to equal the bound hash, the hash of its own workflow bindings (`operatorpayload.WorkflowBindingsHash` of its Publication's bindings; empty for a version that calls no workflow, and none for an unpublished version that calls workflows, which so matches no binding) to equal the bound `bindings_hash` (`matchesBinding`) and its own Publication to verify now through `Server.VerifyWorkflowPublication` (set-up revocation included), and walks its own bindings the same way, at most 8 levels deep and 64 bindings followed in all, a cycle failing closed; any failure refuses the start `version_not_verified` (`409` `WORKFLOW_PUBLICATION_NOT_VERIFIED`, or `SHARED_VERSION_NOT_VERIFIED` through a share), audited, with nothing started. A check that could not be made (`workflow.ErrBoundWorkflowsUnavailable`: no store, a bound version whose record cannot be read, or one whose publication could not be checked because its signer's record could not be read or its signing software credential could not be decided, `workflow.ErrPublicationCheckUnavailable`) refuses it `authorization_unavailable` instead (`503`; a trigger is not stopped). Trigger set-up (create, update, claim) makes the same two checks on the pinned version. A bound version needs no approval for automation of its own: the approval of the version a grant starts covers the composition (`EvaluateWorkflow` evaluates that one version).

The engine carries the rule into the run. A start that names its version (`WithExecutingVersion` or `WithExecutingVersionOwnedBy`; the grant route and a trigger under a grant now name it too) is verified again at admission when it is published and calls workflows, and when that verification does not pass (what its signer set up was revoked after the start check, the verifier failed or is not wired, or the definition is not the stored version) the start is refused (`workflow.ErrCallingVersionNotVerified`, `409` `WORKFLOW_PUBLICATION_NOT_VERIFIED` on the execute and grant routes, `SHARED_VERSION_NOT_VERIFIED` through a share) and never runs with its calls resolved at their latest versions. Otherwise the run records its Publication's bindings (`WorkflowExecution.callsBound`, `boundCalls`; fan-out workers copy them). In such a run `loadWorkflowByName` resolves each call exactly at the bound version from the owner tenant (`Engine.SetWorkflowVersionResolver`, `workflow.NewStoreWorkflowVersionResolver`, installed in `features/controller/server/server.go`), and `workflow.NewComposedWorkflowCheck` requires the version to match the binding (`matchesBinding`, the comparison the start check also uses: name, version, canonical content hash and the hash of the version's own workflow bindings) and its Publication to verify now; a name the Publication binds no version of is refused (`ErrCalledWorkflowNotBound`), as is a missing or changed version or one whose own workflow bindings do not hash to the bound `bindings_hash` (`ErrCalledWorkflowNotVerified`), before anything of the called workflow runs. The run and the calling step store the one sentence "a called workflow did not pass its version check" (`calledVersionRefusal`; the cause stays reachable through `errors.Is`) behind the step's own prefix where it has one (for example `nested workflow execution failed: `); it names no bound version or reason. The called run's rejected record stores it too only when the refusal happens at that run's admission; a refusal when the call loads creates no child record. A run tenant reads them, a client in its run of a shared version included, so the bound version and the reason go to the controller's log only, sanitized (`Engine.refuseCalledVersion`). The called workflow's name is not hidden: a called run refused at its admission keeps it on its rejected run record, and the calling definition names it. The called version then starts as a published version: it is verified at admission, its own calls follow its own bindings, and the nested run's record names the bound version (`run_record.version`). In a person's or a trigger's run its script steps run under its own Publication; a grant-bound run keeps the restricted rule, so a script step of a called version is refused (`ErrScriptStepNotRestricted`), as in any workflow the grant's run did not start itself. An approval checkpoint stores whether the run was bound and its bindings; on resume of a bound run the controller reloads the calling version and re-verifies its Publication (`reverifiedBindings`), and when the bindings it yields are not the stored ones, or the version cannot be reloaded or verified, the run keeps `callsBound` with no bindings, so every call of the tail is refused. A checkpoint that records no bound run (a run that was not bound, or one suspended by an earlier release, whose checkpoint has no bindings) resumes with its calls not bound: its calls after the gate resolve at the latest version, a called version that carries a publication runs as that published version, and the engine still refuses any call of a trigger's, a grant's or a share's run.

A run whose version has no verified Publication that binds its calls keeps the earlier rule. The engine's check refuses any call such a run reaches when it is a run whose record names `grant` or `owner` authority, a run of a shared version, a run started through the relay (record `started_by` `relay`) whose record's origin is a trigger or a grant (the origin is stored beside the record in the execution payload and the approval checkpoint and restored with it, so a run resumed after an approval gate keeps the rule; a relay-started record with no origin, or one that is not `Known`, is refused as an authority not known), a run that carries a grant binding, and a run with no run record or whose record names an authority it does not know (the one start that names no record, the registration approval hook, also runs without an authenticated tenant, in which no called workflow resolves). In a person's own run of an unpublished version (record authority `caller`), each called version resolves at the latest version of its name and is held to the check a direct start of it gets: a version that carries a Publication must verify now through `Server.VerifyWorkflowPublication` in the tenant that owns the calling definition (set-up revocation record included; the controller logs the cause of a refusal, sanitized, through `loggedCalledVersionVerifier`, and the step error names only that the publication does not verify), else the calling step fails, the run fails as a failed step does, and nothing of the called workflow runs; a called version with no Publication runs. A called version that carries a Publication starts as the published version it is (`composedStart` names it with `withBoundCall`): its Publication is verified again at admission, its script steps run under it, its run record names its version and its own calls run at the versions it binds. A called version with no Publication runs under its own permission list only: its script steps are refused and its own calls follow this same rule. In every run an error workflow whose script steps read a run input named like a parameter the engine sets on an error workflow (`original_execution_id`, `original_workflow`, `error_message`, `error_details`; `errorContextInputs`) is refused before it starts (`CheckMappedRunInputs`), so the failed run's identity and error text never become a run input. Every path that runs a called workflow loads it through `loadWorkflowByName`: a `workflow` step, an `error_workflow` step and a composite component, each also when asynchronous; a `workflow_path` reference is refused before any load, and a workflow-level `error_workflows` entry is not executed by the engine (it still counts as a call for the start check). Every fan-out worker stays bound to the same grant: the same guard, ceiling and shared bounds. A worker has no publication of its own, so its script steps are refused, as in any other run. Parallel branches and fan-out workers share one counter of concurrent branches, and a worker is bound by the parent's absolute wall-time deadline. A grant-bound run that suspends at an approval gate keeps its automation run open; on resume the controller rebuilds the run guard for that run and grant (the resume fails closed if it cannot), the checkpoint's grant binding must match its run record and origin, the tail continues the steps, loop iterations and wall time already used, and the grant is checked as the run's origin before every step.

A grant-bound run is bounded: 500 steps (nested steps, loop-body steps and retries counted), 250 loop iterations in total, 10 parallel branches at once and 15 minutes of wall time. The run guard (run open, grant neither revoked nor expired) is checked before every step, so a revocation or an end reaches a running workflow at its next step. A step already dispatched to a steward is not recalled.

A trigger-opened run's binding ends when its execution reaches a terminal status. That includes the tail resumed after an approval gate (`workflow.WithRunBindingEnd`) and an approval that expires or fails, when its checkpoint can still be read. A run suspended at a gate keeps its binding and its open-run slot until the tail finishes or `MaxAutomationRunLifetime` (one hour) passes. The tail resumes under the checkpointed binding with default bounds and the used counts it had, and its guard is rebuilt by `WithResumeGuard`: a tail resumed after the automation run's lifetime is refused at its first step, as is a resume whose checkpoint names a run of another tenant, grant or grant tenant, or whose grant-bound record lost its binding. A run a REST client opened is ended by that client.

A notify, http or webhook step of any run, grant-bound or not, may send only when its version's declared list holds the act (`workflow:notify` or `workflow:call-external`) and the scheme, host and port of its URL are written literally in the workflow (save refuses a templated host, and the run refuses it too). The engine's HTTP client refuses private network destinations, none of these steps follows a redirect to another origin, and a failed request reports the scheme and host only.

The script step of a grant-bound run is the library-script step only: it needs `script_id` and an explicit `script_version`, takes literal parameters for parameters the script declares, and refuses an inline script, a path, a command and secret bindings. Like every script step, it is refused when its `config` sets `generate_api_key` or `api_key_ttl`: a script run is never given an API key. Each script step is judged again by the script evaluator under its own owner tenant's mode and records; approving a workflow does not approve the scripts its steps name.

#### Workflow version permissions

Each workflow version carries a permission list of existing RBAC permission ids, set by a person and stored like a script version's (see [Script version permissions](#script-version-permissions)): namespace `content-permissions-workflow` in the owner tenant's config store, one record per version, bound to the version's approval hash (`WorkflowApprovalHash`, which covers the canonical content hash), written only by `PUT /api/v1/workflows/{id}/versions/{version}/permissions` (`workflow:write`, a person, a presence tap; `GET` needs `workflow:read`). `features/controller/api/perms.go` holds the one record, compare-and-set, hold and audit core for both kinds. A workflow has no basic set of its own.

`features/workflow/step_permissions.go` holds the one table of step kind to required permission. Control flow (`sequential`, `parallel`, `conditional`, `delay`, `for`, `while`, `foreach`, `switch`, `try`, `break`, `continue`, `barrier`, `semaphore`, `lock`, `waitgroup`, `fanout`, `fanin`, `transform`) and `script` always run; `set_ha_role` needs `steward:write-config` and `move_resource_to_cluster` needs `steward:write-config` and `cluster:write-policy`; `workflow`, `composite` and `error_workflow` (and workflow-level `error_workflows`) need `workflow:execute`, and the child runs under its own version's list; `query_ring_health` needs `steward:list`. `task` needs `workflow:run-module`; `http`, `api` and `webhook` need `workflow:call-external`; `notify` needs `workflow:notify`; `approval` needs `workflow:create-approval`. These five ids are registry permissions held by accounts and API keys like any other; a list edit needs the editor to hold what it adds. The stored role catalog (`DefaultRoles`) holds none of the workflow permissions, so no default role changes, and custom accounts and keys keep what they hold: an editor gains the new ids only when granted them. A step type without a row is refused.

The controller gives the engine `Server.WorkflowStepPermissions` (`workflow.WithContentPermissionLookup`). The engine reads the list of the version a run names (the executing version of a manual run or trigger, the version a grant run or the registration hook names with `workflow.WithPermissionListOf`, and for a child workflow the version the store resolver returned) in its owner tenant, bound to the canonical hash of the definition it runs, when it admits the run, and walks every step, nested steps and fan-out worker templates included, before any step starts. A refused run names the step and the permission (`STEP_NOT_PERMITTED`); a list that cannot be read refuses the run. `dispatchStep` checks each step again, and reads the list again for every step that needs a permission, so a narrowed list stops later steps and a read error refuses the step. The list is not stored with the execution: a run resumed after an approval gate refuses a checkpoint whose definition is not the one admitted, reads the list again from the version named in its checkpoint and checks the steps left to run. A refusal persisted with the execution carries only `ErrStepPermissionsUnavailable`; the store's error is in the sanitized log. The `PUT` acts in the caller's own tenant only. A version whose list no person set (git sync, MSP share-down, import, never edited, or a body changed after its list was set), a run that names no version and an engine without a lookup follow the received rule: script steps and control flow only. A version an MSP shares down runs under the list the MSP set on it.

#### Workflow publication

Publishing a workflow version takes a passkey tap: `POST /api/v1/workflows/{id}/versions/{version}/publish/begin` issues a WebAuthn challenge over the operator-payload envelope of the exact version (tenant, name, version, canonical content hash, script bindings, workflow bindings, nonce and expiry), and `.../finish` verifies the assertion under the account's registered credential and stores it as the version's publication. The script bindings (`workflow.ResolveScriptBindings`) name every `script_id` and `script_version` the version's script steps reference, nested steps included, each with `script.ScriptApprovalHash` of that exact version in the workflow tenant's library; `begin` refuses a reference that does not resolve (`SCRIPT_REFERENCE_UNRESOLVED`), and `finish` resolves again, so a library change between the two fails the ceremony. The workflow bindings (`workflow.ResolveWorkflowBindings`, `features/workflow/publish_workflow_bindings.go`; operator-payload type `WorkflowCallBinding`, content key `workflow_bindings`, omitted when empty and sorted by name, so a version that calls nothing signs the bytes it always did) name every workflow the version calls, found by the walk `workflow.ContainsWorkflowReference` also uses (`composition_refs.go`): it visits every `Step` value reachable through the workflow's typed step containers, at any depth, so a new container field is walked without a change, and reads a called name only in the four places a definition names one: the three the engine runs (the `workflow` step's `workflow_call`, the `error_workflow` step's config, composite components) and workflow-level `error_workflows`, which is stored and counted as a call (so it is bound and checked) but never run by the engine; free-form author data (step config, variables, parameters, `http` bodies, `webhook` payloads, transforms) is never read, so a `workflow_name` key there is not a call. Each called workflow is bound once to the highest semantic version the workflow tenant's store (`workflow.NewWorkflowStore`, the store the engine's resolver reads) holds of it that is not deprecated and whose own publication verifies now through `Server.VerifyWorkflowPublication` (set-up revocation included), with its `CanonicalWorkflowHash` and `bindings_hash`: `operatorpayload.WorkflowBindingsHash` of that version's own publication's workflow bindings (lowercase hex SHA-256 of their canonical JSON, sorted by name, each with its own `bindings_hash`), omitted when it calls no workflow, so a binding of a version that calls nothing signs the bytes it always did. The hash covers the called version's workflow bindings only, not its script bindings: a script step names an exact `script_version` in the content `CanonicalWorkflowHash` covers, and the controller's script library neither changes nor deletes a stored version (publishing an existing version with other content is refused `VERSION_EXISTS`; `TenantScriptRepository.Update` and `Delete` are refused). Each binding thus fixes the workflow bindings of the version it binds, and the caller's publication fixes the version of every workflow at every depth: when a called version holds a publication that binds other versions (it was published again after a newer version of a workflow it calls was published, or deleted, saved again with the same content and published), its hash no longer matches and every caller that binds it is refused at start and at the call until that caller is published again; publishing that caller again changes its own bindings hash in turn, so the versions above it are published again from the bottom up. A caller whose binding of a version that calls workflows carries no `bindings_hash` is refused (fail closed) until it is published again. `begin` refuses, with nothing started, a called workflow with no such version, a call by `workflow_path`, a call that names no workflow, a `script-run-*` name and a version that calls more than `workflow.MaxBoundWorkflowCalls` (64, next to the composition budget in `engine_composition.go`) distinct workflows, checked before any called workflow is read (`409` `WORKFLOW_REFERENCE_UNRESOLVED`, naming the called workflow where there is one to name: one with no version that verifies, or a `script-run-*` name). When the publication of a version higher than every one that verifies could not be checked, both steps refuse with `503` `WORKFLOW_REFERENCE_UNCHECKED`, naming that version (`workflow.UncheckedVersionError`), and bind no older version. `finish` resolves again: a newer version of a called workflow published between the two, or a called version published again with other workflow bindings, changes the envelope (`VERSION_CHANGED`). The begin and finish answers and the `workflow.publish` audit event carry the bindings; the web console and `cfg workflow publish` show begin's bindings to the publisher before the passkey prompt. `begin` also names the published callers the publish stops (`stopped_callers`, `workflow.CallersStoppedByPublish`, `features/workflow/publish_stopped_callers.go`): the versions in the publishing tenant that verify now and bind, at any depth, the version whose bindings are about to change, in the order to publish them again, each marked when an enabled trigger pins it. It informs only; when it cannot be computed `begin` succeeds and says so (`stopped_callers_unavailable`). A publication therefore signs the workflow's own content, the content of every library script version it runs and, for every workflow it calls, the version, content hash and own workflow bindings hash that resolved when the publisher tapped. The controller holds no workflow-signing key. The publication is re-verified at every evaluation and every start and nothing is cached. It applies no maximum age. It stops verifying when the version changed or moved tenant, when the stored script or workflow bindings differ from the signed ones, when the stored workflow bindings do not name exactly the workflows the version calls (`workflow.VerifyPublication`: a calling version published before workflow bindings were signed names none, so a person's run of it is refused until a person publishes it again; nothing binds it automatically; a run calls each workflow at the version its publication binds, and triggers, automation grants and shares refuse a calling version until its publication binds the workflows it calls), when the signing credential is no longer registered to the signer account (or its type is no longer permitted, Issue #6143), when the controller holds no record of the signer account, or when an administrator revoked what the signer set up. The signer's current account state (enabled or disabled, its permissions, its tenant) is never read: a change to a person's access does not stop a publication on its own. A deleted signer counts like a disabled one: `api.Server.publicationSignerByID` reads the live account fresh and, when it is gone, the deleted-account record (`deletedAccountByID`), which keeps the passkey public keys and revoked credential IDs, both through `permittedAccountView`; so a deleted signer's publications keep verifying until what that person set up is revoked. An account deleted by an earlier release has no deleted-account record, and its publications stop verifying; a deleted-account record that cannot be read or is not valid fails the verification. Rolling upgrade: a controller node of the previous release rebuilds the envelope without `workflow_bindings`, so a publication that binds called workflows does not verify on it and a start through it is refused (fail closed); a calling version that node publishes carries no bindings and is refused on the upgraded nodes until it is published again on one of them.

**Set-up revocation record (Epic #6490).** Revoking what a person set up (the `revoke_set_up` choice on `PUT` and `DELETE /api/v1/accounts/{username}` and on a role revoke, `POST /api/v1/accounts/{username}/revoke-set-up` and, for a deleted person, `POST /api/v1/deleted-accounts/{id}/revoke-set-up`; `api.Server.revokeSetUpIf`) first stores one durable record per account in the secret store (`api.Server.recordSetUpRevocation`), then revokes the triggers the person owns. `DELETE` stores it right after the account is disabled, before the certificate and session revocations, the deleted-account record and the removal, so a later step that fails leaves the person's publications revoked; that error carries `publications_revoked` and `revoke_incomplete` in its details, and the account's triggers keep running until a retry completes the delete. When the record cannot be stored the delete stops (`500 SET_UP_REVOCATION_FAILED`, the account disabled and kept), so a delete that asked for the revocation never completes without it; a deleted person's set-up can still be revoked later through `POST /api/v1/deleted-accounts/{id}/revoke-set-up`. The record has its own secret type and key (`set-up-revocation-<account id>`, system tenant), so no account lookup or listing reads it; it is written by compare-and-swap, its time only moves forward (which holds across nodes because the store's compare-and-swap is atomic across the cluster), and it is kept after the account is deleted. It is separate from the account record because a controller of the previous release rewrites whole account records and would drop a field it does not know. It is the one per-person revocation record that any check of what a person set up must read. `api.Server.VerifyWorkflowPublication`, the one publication check behind a manual run, a trigger fire, an automation grant run, a shared run and a script step outside a grant, reads it fresh by its key (`api.Server.setUpRevokedAt`; only the store's not-found answer means there is no record, and any other read failure or a record that does not parse fails the verification) and passes it to `workflow.VerifyPublication`. A publication is revoked when its ceremony expiry, which is inside the signed envelope, is no later than the revocation time plus `operatorpayload.WorkflowEnvelopeMaxTTL` plus a fixed one-minute clock-skew allowance (`workflow.PublicationRevocationSkew`, `workflow.PublicationRevoked`): a publication whose ceremony began before the revocation, or within about a minute after it, is revoked; the same person publishing again after that verifies. A record that cannot be stored leaves the revocation incomplete (`publications_revoked: false`, `revoke_incomplete: true`) and the person's triggers are still revoked. The audit event of the route carries the time stored (`set_up_revoked_at`), which is a later revocation's time when one is already stored.

A human also takes a passkey tap to save a workflow (`workflow:write`) and a tap to start one (`workflow:execute`; a person's run now of a library script is confirmed by the person's run signature instead, see [Run Now of a Library Script](#run-now-of-a-library-script)); the steps of a running workflow take no per-step tap. A script step runs outside an automation grant only from a version published with a tap, and that version's publication is verified at each start. The engine hands the verified publication's bindings to the run (`WorkflowExecution.PublishedScripts`); before a published script step queues anything it reads its script version from the library of the tenant that owns the workflow version and refuses the step when the publication holds no binding for that `script_id` and `script_version` (a version published before bindings existed must be published again) or the version's approval hash, computed under the same owner tenant, differs from the bound one. A scheduled, webhook or API-key run of such a version needs no tap. Script steps of nested workflows, of a resumed approval tail and of any run whose caller did not name the stored version are refused outside a grant in v1.

#### Steward final say

Every script a grant can start is a library run. The controller forwards the library script identity and its signature, and the steward verifies the signature against its own trusted keys. A steward refuses a library script without a valid signature from a trusted key under every `script_signing.policy` and trust mode, so controller approval cannot make unsigned library content run on an endpoint.

#### Audit

Every call on an automation route, accepted or refused, is recorded under the grant identity, the run and the event reference (`automation.call`, with `reason` on a refusal), together with `automation.run.begin`, `automation.run.end`, `automation.script.list` and `automation.workflow.run`. Grant create and revoke (`automation_grant.create`, `automation_grant.revoke`), approvals (`content_approval.approve`, `content_approval.revoke`), library mode changes (`content_library.mode_change`) and `workflow.publish` are recorded under the acting human. The credential never appears in a record.

## Multi-Tenancy

The controller enforces strict tenant isolation across all operations.

### Principal Fields: Assurance vs. GlobalScope

Every authenticated `Principal` carries two independent fields that govern different access decisions:

- **`Assurance`** — the identity assurance level (ADR-021). Governs which operations the principal may perform: `AssuranceMachine` (API key, relay-script), `AssuranceBasic` (cfg session, web session), `AssuranceStrong` (mTLS cert). Auth-strength-gated routes (certificate provisioning, RBAC management, etc.) check this field.

- **`GlobalScope`** — whether the principal has cross-tenant visibility (`true`) or is confined to its own tenant subtree (`false`). Today all human-authenticated principals (mTLS cert, cfg session, web session) have `GlobalScope=true`; all machine principals (API key, relay-script) have `GlobalScope=false`.

These signals are **orthogonal**: a future tenant-scoped account type would have `Assurance=AssuranceBasic` but `GlobalScope=false` and would be tenant-confined despite its assurance level. A strongly-authenticated but tenant-scoped service account would have `Assurance=AssuranceStrong` but `GlobalScope=false` — it could perform strongly-authenticated operations but only within its own tenant. Do not collapse these two signals back into one; see ADR-021 Context §"It is load-bearing on an unwritten assumption" for the failure mode this separation forecloses.

### Tenant Model

CFGMS uses a **recursive parent-child tenant model**. Every tenant has a unique identifier and an optional parent identifier. There are no fixed hierarchy levels — "MSP → Client → Group → Device" is a common convention, but the system supports arbitrary depth.

Tenants are identified by **path** (e.g., `root/msp-a/client-1/servers`). Path-based identification enables:

- **Prefix matching** — target all tenants under `root/msp-a/` with a single operation
- **Wildcard targeting** — `root/msp-a/*/production` matches all production groups across clients
- **Efficient resolution** — cfg inheritance walks the path from root to leaf

#### Example: Single MSP

```
acme-msp (root)
 ├── client-a
 │   ├── production
 │   │   ├── device-1 (steward)
 │   │   └── device-2 (steward)
 │   └── development
 │       └── device-3 (steward)
 ├── client-b
 │   ├── servers
 │   │   └── device-4 (steward)
 │   └── workstations
 │       └── device-5 (steward)
 └── internal
     └── device-6 (steward)
```

One root tenant, unlimited depth.

#### Example: SaaS Platform

```
Cell 1                    Cell 2                    Cell 3
─────────────             ─────────────             ─────────────
msp-alpha (root)          msp-beta (root)           msp-gamma (root)
 ├── client-1              ├── client-1              └── ...
 │   └── ...                │   └── ...
 └── client-2               └── client-2
     └── ...                    └── ...
```

Each cell is a complete, independent CFGMS deployment (its own controller cluster, database, blob store, and vault, per ADR-032) with exactly one root tenant; MSPs are children of that root. Cells share no runtime state — there is no shared parent tenant, no cross-cell inheritance, and no cross-cell visibility. This topology enables cfg.is to host hundreds of MSPs across cells with per-MSP isolation, resource scheduling, and billing. Cross-cell concerns (a tenant→cell directory, admin routing, a cross-cell operations view) are deferred until a second cell is justified.

### Cfg Inheritance

Resolution walks every tenant in ancestry order, followed by matching cluster
policies, alphabetically ordered matching roles, and device configuration.
Named resources replace entire earlier blocks; a replacement preserves its
resource position. Security controls such as script-signing floors have their
own tightening rules.

The [inheritance guide](../guides/configuration-inheritance.md) owns the exact
layer/key mapping, merge behavior and effective-config diagnosis procedure.
The effective response includes provenance for tracked resource/setting paths;
use its `sources` metadata rather than inferring origin from the final value.

### Isolation Guarantees

- **Data isolation** — tenants cannot access other tenants' cfgs, DNA, or reports
- **Transport isolation** — each steward connects with its own mTLS client certificate; gRPC service handlers enforce per-steward identity on every call
- **Certificate isolation** — each steward gets its own client certificate
- **RBAC isolation** — permissions are scoped to tenant path; a client admin cannot manage another client's devices
- **Cfg inheritance** — flows down the hierarchy only; children inherit from parents, never sideways
- **Cell isolation** — cells share no runtime state; each cell has exactly one root tenant

## Monitoring and Reporting

### Fleet Visibility

The controller aggregates data from all stewards to provide:

- **Compliance dashboard** — which devices are in desired state, which have drift
- **Health overview** — which stewards are connected, degraded, or offline
- **Performance trends** — historical CPU, memory, disk, network across the fleet (from steward metric uploads)
- **Audit trail** — who changed what cfg, when, and what happened as a result

### Reports

The controller generates reports from aggregated steward data:

- **Compliance reports** — per-tenant, per-group, or fleet-wide compliance status
- **Drift reports** — what changed, when, on which devices
- **Executive summaries** — high-level fleet health for management
- **Export formats** — JSON, CSV, HTML, PDF

### Alerting

The controller evaluates fleet-level conditions and raises alerts:

- Steward disconnection (heartbeat timeout)
- Widespread compliance failure (threshold of stewards reporting drift)
- Cfg distribution failure (steward rejected or failed to apply)
- Security events (unauthorized registration attempts, certificate issues)

## High Availability

### Single Server

The controller runs as a single instance. If it goes down, stewards continue operating independently on their last-known cfgs. When the controller comes back, stewards reconnect and resync.

### Clustered

Multiple controller instances form a cluster with no leader-election protocol
of its own. Cluster membership and leadership authority are both derived from
the **shared PostgreSQL backend** every node already reads and writes — there
is no replicated log, no peer-to-peer consensus transport, and no election
timer (Issue #3763, ADR-031 Decision 5, superseding the Raft-based design of
ADR-028):

- **Cluster membership** — every `ClusterMode` node periodically registers its
  own ID, advertised address, version and start time in the shared
  controller-node registry
  (`pkg/storage/interfaces/business.NodeRegistryStore`,
  `business.NodeRegistryStaleAfter` = 90s). `GetClusterNodes()` reads the
  registry directly; a node that stops registering (crash, graceful shutdown)
  drops out once its record goes stale — there is no separate deregistration
  call and no persisted membership log to recover on restart. A restarting
  node simply resumes registering itself on the next cycle. The record also
  carries a last-seen time that the store sets from its own clock (never the
  registering node's). `ListNodes` omits stale records, so a registry-listed node
  is live: the failover monitor treats it as healthy, and `GetClusterNodes()` /
  `GET /api/v1/ha/cluster` report its version, start time and last-seen from the
  record rather than a published state.
- **Leadership** — one cluster-wide lease (`pkg/lease`, row name
  `controller-cluster-leadership`) is the sole authority. Every node contends
  for it independently via `TryAcquire`; `HasLeadership()` reads a
  monotonic-clock-bounded local cache of the last successful acquire/renew
  (`pkg/lease.SafetyMargin`, derived from `cfg.Cluster.ElectionTimeout` via
  the same 0.8× ratio ADR-029 Decision 1 established for the Raft-era lease).
  A node that can no longer renew — because it lost network access to the
  database, or crashed — has its cached authority lapse on its own clock,
  with no live database read required to detect the loss.
- **State replication** — there is nothing to replicate: every node reads and
  writes the shared PostgreSQL backend directly for cfg data, registration
  records, audit, RBAC, the leadership lease, and cluster membership alike.
- **Automatic failover** — if the leader goes down (or loses database
  reachability), its cached authority lapses within one `SafetyMargin`
  window and any contending node may then acquire the now-expired lease row.
  There is no explicit election: whichever node's next `TryAcquire` lands
  first wins.
- **Split-brain prevention** — two nodes cannot simultaneously hold the same
  lease row for longer than the derived `SafetyMargin` bound: the lease row
  itself is exclusive at the database layer (`AcquireOrRenew`'s
  compare-and-set), and each node's belief that it still holds authority is
  bounded by its own monotonic clock, not by a live check. This is the same
  property ADR-029's Raft-era lease existed to provide; ADR-031 Decision 5
  keeps the property while removing the Raft layer it used to sit on top of.

Stewards connect to any cluster node. If their node goes down, they reconnect to another.

Cross-node steward dispatch — reaching a steward whose control-plane
connection is held by a *different* node than the one that decided to send it
a command — is a separate mechanism from either of the above: see "Cluster
Command Delivery — Routing Table + Internal RPC + Outbox" below.

#### Write Admission (ADR-031 Decision 1)

Every cluster node accepts every read and write; there is no per-request
leadership gate. Before this decision, ~50 inline `HasLeadership()` checks
enforced a leader-only write convention across `features/controller/api`
(inconsistently — a parallel `ungatedHandlerBaseline` ratchet tracked dozens of
handlers that were never gated at all). The shared PostgreSQL database (ADR-007)
was already the only durable store these writes reached, so the gate blocked no
actual race there — it only enforced routing. ADR-031 removes the gates and makes
multi-writer safety explicit at the database layer instead: uniqueness
constraints and compare-and-set on version columns per write path (see "Write
Admission for Mutating Admin API Actions" under the REST API section below for
the inventory).

`HasLeadership()` (lease-backed, ADR-029 Decision 4) still exists and still
governs the one thing that remains a true cluster singleton: background
sweep/expiry/scheduler loops, claimed via `pkg/lease.SingletonJob` (see
Background-Loop Singleton Scheduling below) rather than a request-path gate. It
also remains available for status/diagnostic reporting (`GET /api/v1/ha/status`
et al.). Batch-job command dispatch continues to use lease-token-derived fencing
(sourced from the database lease's monotonic token rather than `GetTerm()`,
per ADR-031 Decision 3) rather than an HTTP-layer gate.

#### Background-Loop Singleton Scheduling (Issue #3762, ADR-031 Decision 4)

Before this story, every background sweep/expiry/scheduler loop ran on **every**
cluster node unconditionally — a multi-node deployment did each sweep once per
node per cycle rather than once per cluster. `HasLeadership()` gated exactly one
of these, and only incidentally: `resumePendingPushes`, a one-shot startup replay
(`features/controller/server/server.go`), not a periodic loop.

Cluster-singleton loops now claim a `pkg/lease` lease before running each cycle,
using the reusable `pkg/lease.SingletonJob` wrapper
(`RunIfLeader(ctx, fn)`) so no call site hand-rolls its own acquire/renew/release
sequence. `ha.Manager.NewBackgroundLoopLease(name, logger)` constructs one,
backed by a lease population distinct from the cluster-leadership lease
(`backgroundLoopLeaseTTL` = 90s, `backgroundLoopRenewInterval` = 20s, independent
of `cfg.Cluster.ElectionTimeout`). It is nil-receiver-safe: a nil `*ha.Manager`
(OSS single-node) and any non-`ClusterMode` deployment yield a `SingletonJob`
that runs every cycle unconditionally — identical to pre-#3762 behavior, so only
genuine multi-node clusters are affected.

**How `RunIfLeader` works:** on each tick, the loop calls
`leaseJob.RunIfLeader(ctx, cycleFn)`. It attempts `TryAcquire` for this cycle;
if another node holds the lease, `cycleFn` is skipped entirely (`RunIfLeader`
returns `false`). If acquired, a background goroutine renews the lease every
`RenewInterval` for as long as `cycleFn` runs — so a cycle slower than the lease
TTL does not lose the lease mid-execution and trigger a duplicate run elsewhere.
The lease is not explicitly released when the cycle finishes; it is left to
expire at TTL, which is simpler than a release round-trip and equally correct,
since no other node can acquire it before then regardless.

**Converted loops and their lease names:**

| Loop | Lease name | Category |
|------|-----------|----------|
| IP-trust dark-window expiry (`IPTrustExpiryJob`) | `controller-ip-trust-expiry` | True singleton — one global sweep across all tenants |
| Pending-registration expiry (`PendingExpiryJob`) | `controller-pending-registration-expiry` | True singleton |
| Manual-review pending expiry (`ManualReviewApprovalHook`) | `controller-manual-review-pending-expiry` | True singleton — a second, independent sweep of the same `PendingRegistrationStore.ExpireStale`, pre-existing and out of scope to merge with the above (this story does not redesign loop business logic) |
| Credential-request / enrolment-token expiry sweep | `controller-credential-request-expiry` | True singleton — one tick covers both the enrolment-token and orphaned-collected-certificate sweeps |
| CLI-login request expiry sweep | `controller-cli-login-request-expiry` | True singleton |
| DNA storage maintenance (`dnaStorage.Manager.runMaintenance`: flush, [retention sweep](#dna-history-retention), optimize) | `controller-dna-storage-maintenance` | True singleton — the longest-running cycle of the set (see the renewal-under-load test below) |
| Workflow trigger cron scheduler (`CronScheduler.checkAndExecuteDueTriggers`) | `controller-workflow-trigger-scheduler` | True singleton — a due trigger must fire once per cluster, not once per node. Every node arms every schedule, so the holder also claims each due time in the trigger store before it fires (`TriggerManagerImpl.ClaimDue`, `business.TriggerScheduleClaimer`; one atomic write to `cfgms_trigger_schedule_claims`, `trigger_schedule_claims` on SQLite): a node that takes the lease later skips a due time already claimed, and fires, late, one that no node claimed if it had armed the schedule before that time. A claimed due time is not fired again, also when its node stopped before the run started or the fire was refused; a trigger that is no longer stored gets no claim and does not fire, and its claim is deleted with it; a claim the store cannot make does not hold the fire back |
| Git-sync per-scope polling (`pkg/gitsync.Syncer`) | `controller-gitsync-scope-<tenant_path>/<namespace>` | True singleton, **one lease per scope** — scopes are independent (many may legitimately poll concurrently across a cluster), so this is many small singletons rather than one global sweep or a claimable work queue. Webhook-triggered syncs (`pkg/gitsync/webhook.go`) are **not** gated: a webhook must run on whichever node received the HTTP request, never wherever a different scope's polling lease happens to be held. |

**No loop in the current, live set is queue-shaped** (a table of discrete,
independently claimable work items) in the `SELECT ... FOR UPDATE SKIP LOCKED`
sense. The one candidate that resembles queue-shaped work —
`features/controller/dispatcher.Dispatcher`, which dispatches queued script
executions per device — is excluded: in cluster mode its `ExecutionQueue` is the
shared database store, claimed row by row with `FOR UPDATE SKIP LOCKED`, and each
node dispatches only to the stewards whose sessions it holds (see
[Execution Queue Entries at Rest](#execution-queue-entries-at-rest)), so it needs
no lease.

Several other loops matching a `time.NewTicker` search were found unwired to any
production binary (RBAC JIT access-manager cleanup, the SIEM engine's four
tickers, directory DNA drift/monitoring, and `features/config/git.DefaultGitManager`,
superseded by `pkg/gitsync`) — dead code, not currently running, so they are out
of this story's live-loop count and were left untouched.

`pkg/configrouting.SyncService` was in that unwired set when this story ran;
Issue #4408 constructs and runs it from `features/controller/server/server.go`
afterward (`Start()` calls `Run`, `Stop()` cancels the context `Start()` passed
it and waits for every per-tenant goroutine to drain). It runs **unleased**: no
`SingletonJob`/`NewBackgroundLoopLease` gate, so in a cluster deployment every
node polls and pulls each git-sourced tenant independently rather than once per
cluster per cycle — the same unconverted shape every loop in this section had
before Issue #3762, not something #4408 introduced new. `SyncTenantWithRemote`
is a fast-forward pull that is a no-op when already up to date, so redundant
per-node polls are wasted work, not a correctness hazard; converting it to the
per-scope lease pattern `pkg/gitsync.Syncer` already uses is a candidate
follow-up, not done here (Issue #4408 wires the service as designed — "Out of
Scope: Changing SyncService's own polling design").

Each git-sourced tenant polls at its own `config_source_poll_interval` tenant
metadata value, floored to **one minute**: a configured value below one minute
(including zero or negative) is raised to one minute rather than rejected. An
absent or unparseable value does not reach the floor at all — `pkg/config`'s
`ParseConfigSource` falls back to a 5-minute default before `SyncService` ever
sees it, and 5 minutes is already above the floor. A tenant with no git config
source is never polled at all — `SyncService` discovers
git-sourced tenants by walking the tenant hierarchy under its configured root
(`rootTenantID`, resolved from the controller's "default" bootstrap tenant
record) and only starts a polling goroutine for tenants whose effective config
source resolves to `ConfigSourceTypeGit`. On a pull that introduces new
commits, the service records a `config_source_sync` audit event and invokes
the same tenant-level cascade recompute that on-request resolution already
performs for that tenant (`ConfigurationServiceV2.GetEffectiveConfiguration`
with an empty steward ID) — not the save=deploy steward fan-out, which is a
separate, write-triggered push registered in
`features/controller/api/server.go`.

A git credential is tied to the repository it was stored for. The credential
named by `config_source_credential` carries a `bound_repository_url` value in
its own secret metadata, written by `cfg tenant config-source set-credential`;
the binding is never read from tenant metadata. Both the mount-point validator
and the git config store (at clone and at every pull) compare that binding with
`config_source_url` by exact equality after normalization, before the secret
value reaches an `Authorization` header. An existing credential without the
binding stops working until it is stored again with `set-credential`, and a
secret store whose provider returns no metadata fails closed. An unbound or
mismatched credential is refused with an error that names the fix (store it
again with `cfg tenant config-source set-credential`) and never contains the
secret value.

**Tests:** `pkg/lease/singleton_test.go` and
`pkg/ha/background_loop_lease_test.go` prove the `SingletonJob`/
`NewBackgroundLoopLease` primitives directly (two-node mutual exclusion, and a
cycle far longer than the lease TTL renewing without a duplicate run). Each
converted loop above carries its own two-node test proving the same property
through its actual production wiring (e.g.
`TestIPTrustExpiryJob_TwoNodes_OnlyOneRunsPerCycle`,
`TestSyncer_PerScopeLease_TwoNodes_OnlyOneRunsPerCycle`); the DNA storage
maintenance loop additionally carries
`TestManager_MaintenanceLease_SlowCycleRenewsAcrossTTL_NoDuplicateRun`, the
renewal-under-load test for the longest-running cycle.

## REST API

The REST API is the admin interface to the controller. All operations are authenticated, authorized via RBAC, and audit-logged.

### API Categories

| Category | Purpose |
|----------|---------|
| **Health** | Controller status, component health |
| **Steward management** | List, inspect, configure stewards |
| **Cfg management** | Upload, validate, distribute cfgs |
| **Registration tokens** | Create, list, revoke tokens for steward bootstrap |
| **Certificates** | List, provision, revoke certificates |
| **RBAC** | Manage permissions, roles, subjects |
| **API keys** | Create, list, delete API keys |
| **Tenants** | Manage recursive tenant hierarchy (create, move, delete tenants at any depth) |
| **Monitoring** | Fleet metrics, health, logs, traces |
| **Compliance** | Compliance status, reports |
| **HA** | Cluster status, leader info, node list |
| **Workflows** | Create, trigger, monitor workflows |
| **Automation** | Automation grants, runs, approvals, library approval modes and workflow publication; see [Automation Grants and Pre-Approved Content](#automation-grants-and-pre-approved-content-adr-036) |
| **Orchestration** | Initiate and monitor multi-node operations |
| **Modules** | List cached modules, approve queued bundles |
| **Live telemetry** | `GET /api/v1/telemetry/ws/{steward_id}` — WebSocket endpoint that fans steward telemetry snapshots (process/service) to browser subscribers in real time. Requires `steward:telemetry` permission. The controller subscribes upstream to the steward (via `TelemetryRequest{subscribe=true}`) on the first browser connection and unsubscribes on the last browser disconnect, preserving the "collect only while watched" property. |

### Steward List Pagination

`GET /api/v1/stewards` returns the full steward list by default and supports optional server-side pagination (Issue #2489) so browser clients can page through large fleets without downloading the full list:

- **Query parameters:** `limit` (integer, 1–500) and `offset` (integer, ≥ 0). `limit` without `offset` implies `offset=0`; `offset` without `limit` is rejected with HTTP 400 (ambiguous page size). Out-of-range or non-integer values are rejected with HTTP 400 and a specific error code.
- **Ordering:** when paginating, results are sorted by steward ID before slicing so pages are stable across requests. This ordering exists solely for pagination determinism — user-facing sort is a client-side concern.
- **Paginated envelope:** when `limit`/`offset` are present, the response `data` payload is an object instead of the plain array:

```json
{
  "stewards": [],
  "total": 0,
  "limit": 100,
  "offset": 0
}
```

`total` is the post-filter, pre-slice steward count, so clients can compute page counts. Pagination composes with the existing filter parameters (`os`, `platform`, `arch`, `status`, `hostname`, `tag`) and applies on both the filtered and unfiltered code paths.

- **Backward compatibility:** requests without `limit`/`offset` return the existing payload shape unchanged — a plain JSON array of stewards — so `cfg` and existing API clients are unaffected.

### Write Admission for Mutating Admin API Actions (ADR-031 Decision 1)

Every state-mutating handler (POST/PUT/DELETE/PATCH) in `features/controller/api` accepts requests on any cluster node — there is no per-handler `HasLeadership()` gate on the request path. Before ADR-031, epic #3411 had gated roughly fifty of these handlers on `HasLeadership()` (the lease-backed authority primitive, ADR-029 Decision 4) while a parallel `ungatedHandlerBaseline` ratchet tracked dozens more that were never gated at all — the leader-only model was a convention, not a completed invariant. ADR-031 Decision 1 removes the convention rather than finishing it: the shared PostgreSQL database (ADR-007) was already the only durable store these writes reached, from any node, so the gate blocked no actual race there.

#### Multi-writer safety is now explicit per write path

Removing the gate transferred the safety obligation it used to provide implicitly to each write path individually. Reviewed and made safe as part of this decision and its dependencies:

- **Credential and CLI-login lifecycle transitions** (WebAuthn credential revocation, enrolment-token spend-then-lodge, both approved→collected transitions, credential issue-and-rebind, credential-request approval) persist via `SecretStore.CompareAndSwapSecret`, keyed on the version read alongside the record — a concurrent conflicting write observes `409 Conflict` rather than silently losing an update (Issue #3775).
- **Audit-chain sequencing** (ADR-004) — per-tenant sequence numbers and `previous_checksum` linkage are assigned by database-side serialization rather than a single in-process drain goroutine, which N cluster nodes running independently could no longer make safe (Issue #3754).
- **Registration-refresh nonces** (ADR-011) — the single-use nonce lives in a durable, cross-node consumable `NonceStore` rather than an in-process cache, so a challenge and its completion can land on different nodes safely (Issue #3755).
- **WebAuthn ceremony state and throttles** (ADR-021) — in `ClusterMode`, the pending state of every passkey ceremony (register, presence, presence token, step-up, operator-payload sign, passkey login, first-passkey enrolment) lives in the shared `NonceStore` under a per-ceremony key prefix (see [Pending Signature Records](#pending-signature-records) for those that are encrypted), so `begin` and `finish` can land on different nodes and each ceremony finishes at most once cluster-wide. The failed-attempt throttles (step-up, passkey login) count on the shared `RateCounterStore`, so spreading attempts across nodes does not multiply the budget. The per-client cap on passkey login ceremonies counts `begin` calls per client in the five-minute ceremony window rather than concurrently pending ceremonies, because a `finish` on another node cannot release a node-local gauge. It counts only begins that did not end in a successful login: a login that completes (assertion verified and session issued) is credited back, once, against the begin window its ceremony began in, so a shared office address can sign in any number of people. A begin that is abandoned, or whose finish fails, keeps counting for the rest of its window; the global begin cap is never credited (Issue #6519). A missing `NonceStore` or a store error returns 503; the node-local map is never a fallback. Outside `ClusterMode` the in-memory maps remain the default (Issue #4527).

#### Config push and background loops

`POST /api/v1/config/push` (`handleConfigPush`), the save=deploy fanout callback (`RegisterFanoutCallback` in `server.go`), and the startup replay of interrupted pushes (`resumePendingPushes`) are, likewise, no longer leadership-gated. Any node now accepts a push, resolves the selector, queries the fleet, writes desired state to the entity graph, and fans out to stewards via `commandPublisher` directly. Delivery durability — one outbox row per targeted steward, committed atomically with the push record so a controller crash mid-fan-out cannot silently drop a steward — is ADR-031 Decision 2, a separate concern from this admission change.

The startup replay is a later act of the caller who made the push, so it takes the crossing decision again for each target steward, on the steward's current tenant, with the same check as the outbox drain (`api.Server.PushRecordDeliveryRefusal`). The push of a root caller subject to the crossing boundary (ADR-025) is replayed to a steward below root only while a crossing that admits that caller is active, and a push whose record does not state its origin is not replayed below root. A steward whose decision cannot be made because a lookup fails is not sent to either. The replay neither reads nor changes a delivery row: it decides on the push record alone, and the outbox drain decides on its own before it sends a row that is still `pending`. The push record ends `completed` when at least one send succeeded or nothing was withheld or failed, and `failed` otherwise.

`HasLeadership()` remains the correct primitive for the one thing that is still a genuine cluster singleton: background sweep/expiry/scheduler loops, which claim a `pkg/lease.SingletonJob` lease per cycle rather than gating a request (see Background-Loop Singleton Scheduling above). It also remains available for status/diagnostic reporting. `IsLeader()`/`IsRaftLeader()` — the raw Raft replication-protocol primitives the architecture rule (Story #3391) used to police outside `pkg/ha` — were deleted along with Raft itself (Issue #3763); `TestNoRawLeaderPrimitiveOutsidePkgHA` (`pkg/ha/architecture_test.go`) remains in place as a name-based guard against either being reintroduced.

#### Retired: the baseline ratchet

`features/controller/api/architecture_test.go`'s `TestNoUngatedMutatingHandler` and its `ungatedHandlerBaseline` map — the mechanism that used to enforce the gate and track handlers still owing one — are deleted along with the gates themselves (Issue #3761). Per ADR-031 Decision 1, epic #3411's remaining scope (gating the handlers the baseline still listed) inverts rather than completing: there is no gate left to add those handlers to. `check-architecture` no longer runs this test; `TestNoRawLeaderPrimitiveOutsidePkgHA` (Story #3391, `pkg/ha/architecture_test.go`) is unaffected and continues to run as part of the same Makefile target.

---

## Module Cache and Approval Workflow

The controller fetches module bundles from configured git sources, verifies publisher signatures, assigns an approval decision, and stages approved bundles in a content-addressed on-disk cache.

### Cache Filesystem Layout

Bundles are stored at:

```
<data_dir>/module-cache/<publisher>/<name>/<version>/<content_hash>/
    manifest.yaml      — module metadata (ModuleMetadata)
    binaries.yaml      — os-arch → relative binary path index
    signatures.yaml    — publisher signatures
    content_hash.txt   — original content hash (pre-path-sanitization)
    approval.yaml      — current approval state
```

The `<content_hash>` directory name is a path-safe transformation of the bundle's SHA-256 content hash. Standard base64 characters (`/`, `+`, `=`) are replaced with filesystem-safe equivalents; the original hash is preserved in `content_hash.txt` and returned by all cache operations.

**Idempotency:** `Put()` with the same content hash is a no-op. `Put()` with a different hash at the same `(publisher, name, version)` returns `ErrContentAddressConflict`.

### Git Source Resolver

`GitSourceResolver` maps `module_sources:` config blocks to git clone URLs:

```yaml
module_sources:
  cfgms:
    type: git
    base: https://modules.example.com/cfgms
```

For a reference like `cfgms/hyperv@0.2.1`, the clone URL is `<base>/<name>` (e.g. `https://modules.example.com/cfgms/hyperv`). Clones use `--depth 1` for minimal network and disk usage. Publisher, name, and version components are validated to reject path traversal sequences before use.

### Approval State Machine

Each bundle in the cache has one of three approval states:

```
                    ┌─────────────────┐
  Trusted publisher │                 │
  + valid signature │  auto-approve   │──────────────┐
                    └─────────────────┘              │
                                                     ▼
  [bundle arrives]──►  evaluate()  ──► pending ──► approved
                                          │
                    Unknown publisher     │  (admin Approve())
                                          │
                    ┌─────────────────┐   │
  Signature fails   │                 │   │
  (tampered bundle) │     reject      │◄──┘ (only from pending)
                    └─────────────────┘
                          ▼
                       rejected
```

**`ApprovalWorkflow.Evaluate(bundle, store)` rules:**

| Condition | Decision |
|-----------|----------|
| Publisher in trust store AND signature passes `VerifyBundleSignature` | `AutoApprove` |
| Publisher NOT in trust store | `QueueForReview` |
| Publisher in trust store but signature fails | `Reject` |

**Default trust list:** `["cfgms"]` (seeded from `pkg/modules/trust.CFGMSPublisherIdentity()`).

### `cfg module` CLI

```
cfg module list [--status pending|approved|rejected]
cfg module approve <publisher>/<name>@<version> [--content-hash <hash-or-prefix>]
```

`cfg module list` calls `GET /api/v1/modules` with an optional `?status=...` query parameter and renders a tabular summary of publisher, name, version, approval status, and (truncated) content hash. The module cache has no tenant dimension (modules are publisher-signed and cluster-wide, per ADR-006), so there is no `--tenant` filter.

`cfg module approve` resolves `<publisher>/<name>@<version>` against `GET /api/v1/modules/approvals` (the pending review queue) to find the matching entry's composite address, then calls `POST /api/v1/modules/approvals/<address>/approve`, which invokes `ApprovalWorkflow.Approve()` server-side. Only bundles in `pending` state can be approved; an error is returned for bundles that are already approved or rejected, or for a ref with no matching pending entry.

**The ref is not a unique key.** The cache is content-addressed — its key includes the content hash — so several distinct bundles can be pending under one `publisher/name@version`, and a `QueueForReview` bundle's publisher name is self-asserted manifest data because that decision is reached before any signature is verified. A ref matching more than one pending entry is therefore **refused** with an error listing every candidate content hash; `--content-hash` (full value, or a prefix unique within that candidate set) names the reviewed bundle. On success the command echoes the approved content hash, so the operator's confirmation binds to specific content rather than to the mutable triple.

Admin mTLS authentication (via admin bundle file) is required for both commands, following the same auth pattern as `cfg registration approve`.

**Presence ceremony (Issue #4287, ADR-021 Amendment 7).** `module:approve` carries `RequireUserPresence: true` — an authenticated, `AssuranceStrong` admin credential is not enough; the request also needs a fresh, single-use presence token proving a human touched their security key for this specific approval. `cfg module approve` cannot run that WebAuthn ceremony itself (no browser, and a CLI-local loopback listener can never satisfy a relying party configured for the controller's own origin — the rejected shape from ADR-021 Amendment 4). Instead it drives a controller-served relay:

1. Lodge — `POST /api/v1/cli-presence/lodge`, bound to the exact pending action: HTTP method, path, a SHA-256 of the request body, and the `module:approve` permission. Authenticated by the same credential that received the `401` step-up challenge; API-key (`AssuranceMachine`) principals cannot lodge one at all (ADR-021 Amendment 7 Decision 2).
2. Relay page — `cfg` prints a short confirmation code and opens `https://<controller>/cli/presence?request_id=<id>`, served by the controller's own web UI under its configured `rp_origins`. The admin confirms the code and completes the presence ceremony there (`POST /api/v1/webauthn/presence/begin|finish`, `userVerification: "required"`). The page's consent text is the binding itself — permission, method, path and request-body digest, read from the lodged record; the relay has no caller-supplied description field at any layer, so the action displayed is the action the token is bound to. The minted presence token is bound to the same method/path/body-hash/permission the CLI lodged — never to anything the browser page itself supplies — and requires the same account that lodged the request.
3. Collect — `cfg` polls `POST /api/v1/cli-presence/{id}/collect` for the single-use token, then retries `POST /api/v1/modules/approvals/<address>/approve` with `X-Presence-Token` attached.

An expired or unknown request, a code mismatch, a ceremony failure, an unconfigured relying party, or an assurance level that cannot reach `AssuranceStrong` each fail the command closed with a distinct error — the guarded approval is never sent without a valid, action-bound token.

**Fresh passkey tap for every presence-gated action (Issue #5297, ADR-021 Amendment 9).** Every presence-gated action is confirmed by a fresh passkey tap, either in the browser step-up flow or through the `cfg` relay; both are equal paths, so a web-only admin without `cfg` installed can run every action. The presence token is bound server-side to one exact action (method, canonical path with query, body hash and permission), is single-use and short-lived; `requirePermission` refuses a token presented for any other action with `presence_token_action_mismatch`. Two relay rules stay in force: only a cfg session or an mTLS admin certificate can lodge a relay request (`WEB_SESSION_CANNOT_LODGE` for a web-cookie session; the principal carries an explicit authentication channel, and an unknown channel is refused), and a relay request ID attaches only to the ceremony that named it at `presence/begin` (`REQUEST_CEREMONY_MISMATCH` otherwise). Tenant deletion approval can also be run with `cfg tenant approve-delete <tenant-id>`.

**Script runs, script privilege changes and script publication (Issue #5416).** `steward:execute-scripts`, `script:admin` and `script:publish` carry `RequireUserPresence: true` on top of `AssuranceStrong`, so every route they gate needs a fresh, action-bound passkey tap (browser step-up or `cfg` relay) unless the route is listed in the requirement's `PresenceExemptRoutes`. `script:publish` gates `POST /api/v1/scripts` and `POST /api/v1/scripts/{id}/versions` and has no exemption. The default is a tap: a new route under any of these permissions is gated without anyone remembering to add it. Each exemption is `"<METHOD> <mux path template>"`, matched against `mux.CurrentRoute(r).GetPathTemplate()`; a request with no readable current route is never exempt. The exempt routes skip only the presence check and still pass every other check:

| Permission | Exempt route | Reason |
|------------|--------------|--------|
| `steward:execute-scripts` | `DELETE /api/v1/runs/{run_id}` | Cancelling a run stops work rather than starting it |
| `steward:execute-scripts` | `POST /api/v1/runs/command` | An inline command already carries a per-action X.509 operator signature over the command envelope |
| `script:admin` | `GET /api/v1/scripts`, `GET /api/v1/scripts/{id}`, `GET /api/v1/scripts/{id}/versions/{version}/permissions` | Read-only |
| `workflow:execute` | `GET /api/v1/scripts`, `GET /api/v1/scripts/{id}`, `GET /api/v1/scripts/{id}/versions/{version}/run-workflow` | Read-only: the run-pick view and the run state a person needs to pick and run a script now |

`workflow:execute` also lists `POST /api/v1/workflows/{id}/execute` in `SignedRunRoutes`: a person's request there for a `script-run-` workflow skips the presence check because it must carry the person's verified run signature (`400` `RUN_SIGNATURE_REQUIRED` otherwise); the middleware and the handler apply the one predicate `personMustSignRun` (a principal on a person channel; one with no account cannot sign and the handler refuses it). Every other workflow, and every caller on another channel, keeps its check ([Run Now of a Library Script](#run-now-of-a-library-script)).

A per-tenant assurance override that sets `RequireUserPresence` clears the exemptions for that permission, the signed-run route included; an override that sets only a higher `MinOverride` leaves them in place. At construction the server walks the router and fails if any `PresenceExemptRoutes` or `SignedRunRoutes` entry matches no registered route, so a renamed route cannot leave a stale exemption. Opening a remote terminal (`POST /api/v1/terminal/tickets/{steward_id}`) is confirmed by its per-action operator passkey proof over the terminal-open envelope (steward, shell, nonce, expiry), and an inline command by its per-action X.509 operator signature; neither takes a second tap. No REST route schedules a script today.

**Installer writes, binary publish, rollout start and upgrade dispatch (Issue #5298).** `installer:upload`, `installer:delete`, `installer:publish:steward` and `installer:dispatch:steward` carry `RequireUserPresence: true` on top of `AssuranceStrong`, so a human session confirms each of these with a fresh, action-bound passkey tap: installer artifact upload and delete, steward binary publish, `POST /api/v1/rollout` (rollout start), `POST /api/v1/stewards/upgrade` (upgrade dispatch) and `POST /api/v1/launcher-rollout` (launcher rollout start). Rollout halt (`POST /api/v1/rollout/{rollout_id}/halt`), upgrade rollback (`POST /api/v1/stewards/upgrade/{upgrade_id}/rollback`), launcher rollout halt (`POST /api/v1/launcher-rollout/halt`) and launcher rollback (`POST /api/v1/launcher-rollout/rollback`) are listed in `PresenceExemptRoutes` and need no tap, so stopping or reverting a rollout stays fast during an incident. Scoped API keys that hold these permissions run all of these routes without a tap: the four requirements set `AllowMachine: true`, a code-only opt-in under which an `AssuranceMachine` principal skips the `Min` and presence checks while RBAC and tenant scoping still apply. Assurance-policy overrides can raise `Min` or demand presence for human principals but cannot set or clear `AllowMachine`. Boot-time `scanAPIKeysForPrivilegedAccess` does not warn on `AllowMachine` permissions.

## Observe-Resolution: DNA-driven Module Activation

`ResolveObserveModules` (`features/controller/modules/resolution/observe.go`) computes the set of modules a steward should observe based on its baseline DNA attributes and the registered module manifests.

### How it works

Each module manifest may carry an `observe_when` list of predicates. `ResolveObserveModules` takes a DNA attribute map and a slice of manifests, and returns the names of modules that match:

- A manifest with no `observe_when` (nil or empty) is **never** included. Absence means "never auto-pull for DNA" (ADR-024 §2).
- Predicates within a single manifest use **OR semantics**: any one matching predicate activates that module.
- `equals` requires an exact string match of the DNA attribute value.
- `contains` requires `strings.Contains` on the DNA attribute value.

### Relation to `ResolveCfgRequiredModules`

These are two distinct resolution functions serving different triggers:

| Function | File | Trigger | Input | Purpose |
|---|---|---|---|---|
| `ResolveCfgRequiredModules` | `resolution.go` | Cfg deployment | `required_modules:` list from cfg | Verify/fetch/approve modules before a cfg can deploy |
| `ResolveObserveModules` | `observe.go` | Baseline DNA available | DNA attribute map + manifests | Determine which modules to auto-pull for read-only DNA observation |

Do not conflate the two. `required_modules:` is a deployment-time cfg contract; `observe_when` is a baseline-fact-driven auto-pull signal. They use separate code paths intentionally.

### Purity guarantee

`ResolveObserveModules` is a pure function — no I/O, no RPC, no side effects. Wiring the result into a steward-facing command is done by the server's `handleObserveSweepRequest` handler (see below).

### Tier-2 observe RPC (Issue #3104, ADR-024 Amendment 1)

The observe-resolution path is triggered by the steward's Tier-2 convergence cycle:

1. **Steward → Controller:** On every Nth convergence tick (N = the steward's `steward.observe_sweep_n` config key, default 10), the steward publishes `EventObserveSweepRequest` carrying its current baseline DNA attribute map in `Details["baseline_dna"]`.
2. **Controller:** `handleObserveSweepRequest` in `features/controller/server/` receives the event, calls `ResolveObserveModules(baselineDNA, manifests)`, and — if any modules matched — sends `CommandObserveModules` back to the originating steward. The command's `params["modules"]` field carries a JSON array of `{name, kind}` specs.
3. **Steward:** `handleObserveModules` receives the command, loads each module via the signed/trust-verified pull path, runs `Get()` read-only, and merges the resulting fragments into the existing DNA fragment set via `setCurrentDNAFragments`.

If no modules match (empty resolution result), no command is sent — the steward's DNA update is skipped for that Tier-2 cycle. If the manifest provider is unavailable, the handler returns without sending a command (non-fatal).
