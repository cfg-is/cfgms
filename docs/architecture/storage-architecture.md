# Storage Architecture

> **Source of truth**: [ADR-003: Storage Data Taxonomy](decisions/003-storage-data-taxonomy.md).
> This document is the operator-facing walk-through of the decision recorded in ADR-003.

## Summary

CFGMS controller storage is partitioned into five data types. Each type has its own interfaces and its own backend selection. Deployments compose one provider per type rather than choosing a single global backend.

Git is not a storage backend. File-based storage is served by a flat-file provider; the operator is responsible for backups. Git re-enters the architecture as an *optional sync source* for admin-designated config scopes, implemented by a single git-sync component that works against both flat-file and PostgreSQL backends.

> **Scope note**: This document covers controller-side storage. Steward persistence (local config file, OS keychain, in-memory state between convergence runs) is a separate, simpler concern.

## The Five Data Types

| Type | Local deployment examples | Hosted deployment options |
|------|-------------|-------------------------|
| Business data | SQLite | PostgreSQL |
| Config storage | Flat file | PostgreSQL |
| Config *git sync* (optional, per-scope) | External git origin → flat file | External git origin → PostgreSQL |
| Secrets | SOPS files | SOPS or OpenBao; select an implemented provider |
| Timeseries: logs of the stewards (`LogStore`) | SQLite, in a file of its own | PostgreSQL |
| Timeseries: the controller's own logs | File logging provider | Timescale logging provider |
| Blobs | Local filesystem | S3-compatible object storage |

**Deployment columns are examples, not licensing tiers.** Backend choice and
single-root/multi-root topology do not create separate license tiers. All CFGMS
code is AGPL-3.0; commercial embedding terms concern incorporation into
proprietary products. The implemented secrets providers are under
`pkg/secrets/providers/`, and logging providers under `pkg/logging/providers/`.
See [LICENSING.md](../../LICENSING.md).

### What belongs where

- **Business data**: tenants, stewards, commands, RBAC, sessions, audit logs, registration tokens, client-tenant records. Transactional, queryable, must survive restart.
- **Config storage**: human-editable configs (templates, policy, firewall rules). May be edited in the backend directly or imported from an external git origin via git-sync.
- **Secrets**: credentials, API keys, certificates. Always encrypted at rest.
- **Timeseries**: metrics and logs. Append-only, retention-driven, purged by age.
- **Blobs**: installer binaries, script bodies, report exports. Large, cheap, immutable.

## Git Is a Sync Source, Not a Backend

The previous architecture treated Git as a first-class storage backend (one commit per write, history-as-audit). That has been retired. Git now enters the architecture only as an *external source* that the admin binds to specific config scopes.

### The model

1. The admin designates one or more **scopes** (tenant path + namespace, e.g., `root/msp-a/client-1/firewall`) as git-synced.
2. Each scope binds to an external git origin: URL, branch, credentials reference.
3. The git-sync component pulls from each bound origin on webhook (push event) with a polling fallback.
4. Imported configs write through to the controller's config backend — the selected flat-file or PostgreSQL backend.
5. Unbound scopes live natively in the backend.
6. The read path is always the backend. Git is the *editing surface* for bound scopes, not a query target.

**v1 is strictly one-way, read-only** (git → backend). The controller never writes to the git origin. For bound scopes, all edits happen at the git origin — the admin opens a PR, merges it, and git-sync pulls the result. A config file deleted or renamed at the origin is removed from the store on the next sync; only entries written by git-sync are removed. A launcher declaration (`steward.upgrade.desired_launcher_version` and `allow_launcher_downgrade`) is the exception: it is set only through the launcher rollout API, so the controller's git sync applies the general config write rule to every document it stores in a namespace the resolver reads the declaration from (`stewards`, `msp-policies`, `client-policies` and `group-policies`; `pkg/config.IsLauncherDeclarationNamespace`). The resolver never applies the launcher fields of a document in another namespace. A repository document that sets, changes or downgrade-authorizes a declaration differing from the stored one is refused (the stored entry is kept, the other files still sync, and the refusal is logged, audited as `git_sync_config_refused` and listed in the scope status, whose `LastError` names the refused files although the commit counts as synced). A refused file is kept at its stored content and is imported again with the next commit after the stored declaration has changed (for example after a halt); a document that leaves the fields out has the stored declaration carried in; and a removed file whose stored document declares a launcher is replaced by a document holding only the declaration (Source `launcher-declaration-retained`, audited as `git_sync_config_retained`), which later syncs do not remove. A role config (namespace `role-policies`) whose selector carries a tenant path, the role's own tenant included, is refused too, as `POST /api/v1/roles` refuses it, and the refusal is reported in the same places; the file is imported once its selector has no tenant path. All other documents are stored as the repository holds them. UI-initiated edits on bound scopes are not supported in v1; they either fail or fall through to unbound scopes. Bidirectional sync is out of scope for v1 and will be a future ADR if demand emerges.

### One sync path across storage backends

The same git-sync code path serves local and hosted deployments. The only variable is the backend adapter it writes through to. This avoids the fork that would result from git-as-backend-for-OSS and git-sync-for-SaaS existing side-by-side.

### Implementation: `pkg/gitsync`

The git-sync component lives in `pkg/gitsync/` and is wired into the controller server at startup.

**Key types:**

| Type | Purpose |
|------|---------|
| `ScopeBinding` | Binds a tenant path + namespace to an external git origin (URL, branch, credential ref, polling interval) |
| `BindingStore` | Persists bindings to `<data-dir>/.gitsync/bindings.json`; tracks last-synced SHA per scope |
| `Syncer` | Orchestrates clone/pull, idempotency checks, and write-through to `ConfigStore` |
| `WebhookHandler` | HTTP handler for push-event webhooks; validates HMAC-SHA256; dispatches `TriggerSync` |

**Scope binding fields:**

| Field | Description |
|-------|-------------|
| `TenantPath` | CFGMS tenant path, e.g. `root/msp-a/client-1` |
| `Namespace` | Config namespace supplied by the bound origin, e.g. `firewall` |
| `OriginURL` | External git repository URL |
| `Branch` | Branch to track (default: `main`) |
| `CredentialsRef` | Credential reference: `""` = anonymous, `"env:<VAR>"` = env var, path = file |
| `WebhookSecretRef` | Webhook HMAC-SHA256 secret reference (same format as CredentialsRef); required for the binding to be webhook-triggerable |
| `PollingInterval` | Polling frequency; minimum 60 s; zero disables polling |

**Credentials (v1):** `CredentialsRef` and `WebhookSecretRef` accept a `pkg/secrets` `SecretStore` key (prefix `secret:`, resolved through `gitsync.WithSecretStore`), an environment-variable name (prefix `env:`), or a filesystem path to a file containing the credential.

**Webhook endpoint:** `POST /api/v1/webhooks/git-push`. Accepts GitHub and GitLab push-event payloads. The HMAC-SHA256 signature is the endpoint's only credential, so validation is mandatory and fails closed: every binding matched by a push event must carry a `WebhookSecretRef`, and `X-Hub-Signature-256` must validate against it. Requests with an invalid or missing signature — and requests matching a binding that has no `WebhookSecretRef` — are rejected with HTTP 401. A binding without a webhook secret is not webhook-triggerable; it still syncs on its `PollingInterval`.

**Polling:** Minimum interval is 60 seconds. Polling goroutines are per-scope; a failure in one scope does not block others.

**Idempotency:** The syncer tracks the last-synced commit SHA per scope in the `BindingStore`. Re-syncing the same commit is a no-op — `ConfigStore.StoreConfig` is not called a second time.

**Document guard:** `gitsync.WithDocumentGuard` makes each store and prune one atomic read-modify-write of the entry (`cfgconfig.AtomicUpdate` / `AtomicDelete`) judged by the guard against the entry stored at that moment. The controller wires `service.GitSyncGuard`, which applies the launcher declaration rule and the role selector rule above. A document that neither rule concerns is stored as the repository holds it.

**Conflict detection:** v1 does not merge; if the remote has diverged from the last-synced commit in a non-fast-forward way, the sync is logged and skipped for that scope.

**Scope isolation:** A failure syncing one scope (origin unreachable, auth failure, branch not found) does not stop other scopes from syncing. Errors are logged with origin URL sanitized (`logging.SanitizeLogValue`).

## MSP GitOps Example

An MSP hosting configs on GitHub with PR-based change management continues to work exactly as today:

1. MSP keeps config repo on `github.com:msp-corp/cfgms-configs`.
2. Admin binds scope `root/msp-corp` to that origin, branch `main`.
3. Config author opens a PR on GitHub.
4. Reviewer approves and merges.
5. GitHub sends webhook → CFGMS git-sync imports the merged tree.
6. Scopes not under `root/msp-corp` (e.g., fleet-wide policy set by the platform admin) stay in the backend, unaffected.

Imported configs land in the selected flatfile or PostgreSQL backend. Backup,
replication and point-in-time recovery depend on that backend and its operating
procedures, not a separate license tier.

## Flat-File Provider

The flat-file provider (`pkg/storage/providers/flatfile`) is the local composite default for config storage. It stores configs and audit logs as files under a configured root directory.

On Linux and macOS the provider creates every directory `0700` and every file `0600`, so stored data is readable only by the owning account. Directories and files that already exist keep their current mode.

**File layout**:

```
<root>/
  <tenantID>/
    configs/
      <namespace>/
        <name>.<format>    # JSON-encoded ConfigEntry; extension = data format
    audit/
      <YYYY-MM-DD>.jsonl   # Append-only JSONL; one entry per line
```

**Admin responsibilities**:
- Backups. CFGMS does not version at the storage layer. Use filesystem snapshots, rsync, restic, or an equivalent.
- Filesystem durability. Choose and verify filesystem persistence and a backup/restore procedure for the
  deployment; a disk type alone is not a durability guarantee.
- Access control. Directory is readable/writable only by the controller process.

**What the flat-file provider implements**:
- `ConfigStore`: store, retrieve, list, delete configs; inheritance resolution via tenant path
- `AuditStore`: append-only JSONL per day per tenant; immutable entries; purge/archive by date

**What the flat-file provider does not do**:
- Automatic version history. (`GetConfigHistory` returns the current version only. Use git-sync if you want PR-based change management.)
- Replication. (Use PostgreSQL if you need HA.)
- Arbitration. (Single-writer; not safe for multiple controllers to share the same root.)
- Business-data stores (`RBACStore`, `TenantStore`, `SessionStore`, etc.) — these belong in SQLite/PostgreSQL.

**Registration**: The provider auto-registers on import via `init()`. A blank import is sufficient:

```go
import _ "github.com/cfgis/cfgms/pkg/storage/providers/flatfile"
```

## Retired Git backend

The current controller rejects the retired Git backend. Git sync is a separate
editing/import path, not a storage backend. The
[backend migration guide](../operations/backend-migration.md) owns
exclusive-write cutover between the supported backends.

## Interface Layout

[Storage interfaces](../../pkg/storage/interfaces/README.md) owns the current
five-type package layout and store contracts. Durable stores and rebuildable
caches are distinct; do not infer persistence from an in-memory cache field.

## Configuration Example

Use [the boot schema](../reference/config-schema.md),
[canonical controller config](../deployment/controller.cfg) and
[cluster storage](../operations/cluster-storage-config.md) for exact field
placement. Backend choice is per data type, not a fabricated nested business
configuration tree.

## Blob Storage

Blobs are large, immutable artifacts: installer binaries, script bodies, report exports, DNA snapshots. They are not embedded in config entries; they live in a dedicated `BlobStore` provider.

### Interface

`pkg/storage/interfaces/blob/blob_store.go` defines the `BlobStore` interface and associated types:

```go
// BlobKey uniquely identifies a blob within CFGMS.
type BlobKey struct {
    TenantID  string // Mandatory. Multi-tenant isolation.
    Namespace string // Category partition (e.g., "installers", "reports", "dna-snapshots").
    Name      string // Blob name within the namespace.
}

// BlobStore methods: PutBlob, GetBlob, DeleteBlob, ListBlobs, BlobExists, HealthCheck
```

`BlobStore` is **not** part of the general `StorageProvider` interface. It has its own registry in `blob_provider.go` (`RegisterBlobProvider` / `GetBlobProvider` / `CreateBlobStoreFromConfig`) following the same auto-registration pattern.

### Providers

| Provider | Package | Local default | Notes |
|----------|---------|-------------|-------|
| `filesystem` | `pkg/storage/providers/blobstore/filesystem/` | Yes | Streams via `io.Copy`; atomic temp+rename writes; SHA-256 sidecar |
| `s3` | `pkg/storage/providers/blobstore/s3/` | No (operator choice) | AWS SDK v2; bucket + prefix key mapping; JSON sidecar object |

Both providers:
- Validate that `BlobKey.TenantID` is non-empty (`ErrBlobTenantRequired`).
- Store a JSON metadata sidecar (`<key>.meta.json`) alongside each blob holding `ContentType`, `Size`, `Checksum` (SHA-256 hex), `CreatedAt`, and `Labels`.
- Compute SHA-256 during the write pass (no re-read required).

**Filesystem provider specifics**:
- Blob path: `<root>/<tenantID>/<namespace>/<name>`
- Writes are streamed through `io.TeeReader` into a temp file; SHA-256 is computed inline; the temp file is renamed atomically to the final path (`os.Rename`).
- On `GetBlob`, the returned `io.ReadCloser` is a `checksumVerifyingReader` that computes SHA-256 during reads and returns `ErrBlobChecksumMismatch` at EOF if the digest does not match the stored checksum.

**S3 provider specifics**:
- Object key: `[prefix/]<tenantID>/<namespace>/<name>`; metadata sidecar: `<key>.meta.json`
- Configured via `bucket` (required), `region`, `endpoint_url` (for MinIO/local dev), `prefix`, `access_key_id`, `secret_access_key`.
- Uses an injectable `s3API` interface so tests run against an in-memory implementation without requiring a real S3/MinIO endpoint.

### Configuration example

For a local controller, the actual `BlobStorageConfig` boot shape is:

```yaml
blob_storage:
  root: /var/lib/cfgms/installers
```

When omitted, the root defaults to `<data_dir>/installers`. This is not a
`blobs.provider` block. Cluster deployments obtain the shared S3 configuration
through `storage.cluster`; use the [cluster walkthrough](../deployment/controller-cluster/walkthrough.md)
and the current `ClusterStorageConfig` in `features/controller/config/config.go`.
The provider registry's S3 configuration is a Go factory contract, not a second
public YAML schema.

### Multi-tenant isolation

`BlobKey.TenantID` is mandatory and maps directly to a path segment (filesystem) or key prefix (S3). An empty `TenantID` returns `ErrBlobTenantRequired`. The filesystem provider additionally rejects key components containing `..` or `/` to prevent path traversal.

## Implementation Status

Per ADR-003, the providers and interfaces above are **not all implemented today**. The ADR ratifies the direction; implementation is tracked by the **Storage Architecture: Five-Type Data Taxonomy (ADR-003)** epic and its sub-stories. See the ADR's [Code Changes Required](decisions/003-storage-data-taxonomy.md#code-changes-required) section for the authoritative sub-story list and priorities.

### Completed (as of Epic #647)

| Provider | Story | Stores implemented |
|----------|-------|--------------------|
| `pkg/storage/providers/sqlite` | #662 | `TenantStore`, `AuditStore`, `RBACStore`, `RegistrationTokenStore`, `SessionStore` |
| `pkg/storage/providers/flatfile` | #661 | `ConfigStore`, `AuditStore` |
| `pkg/storage/providers/sqlite` | #663 | `StewardStore` |
| `pkg/storage/providers/flatfile` | #663 | `StewardStore` |
| `pkg/storage/providers/sqlite` | #665 | `CommandStore` |

### StewardStore (Issue #663)

`StewardStore` is the durable fleet registry. The controller persists per-steward data (ID, hostname, platform, arch, version, IP address, status, `registered_at`, `last_seen`, `last_heartbeat_at`) so the fleet view survives controller restarts without waiting for all stewards to re-register. `RegisterSteward` sets `registered_at` and `last_seen` itself; `ImportSteward`, which the storage migration uses, stores the three times of the source record.

**Status values**: `registered` → `active` → `lost` / `deregistered`. Records are never deleted; `lost` and `deregistered` stewards are retained for audit history. `UpdateHeartbeat` moves a `lost` record to `active` in the same write and keeps every other status.

**Requested removal of the agent**: the record's `removal` field holds the state of a removal request (`pending`, `waiting_signature`, `sent`, `started`, `finished`, `failed`, `cancelled`; a JSON `removal` column in the SQL providers, empty = none). Its writes after registration are `CompareAndSetRemoval`, a tenant move and an identity rebind. `CompareAndSetRemoval` applies on the expected revision (0 = none stored), and not when the removal names another tenant than the steward's; it stores the next revision. A tenant move clears who asked, the reason and the notes of every removal and ends an open one: `cancelled` when no command was ever sent, `failed` otherwise. `RebindStewardIdentity` and `RebindStewardIdentityIf` cancel an open or failed removal, keep a cancelled one and drop a finished one in the same write. A stored value with an unknown state, and in the SQL providers also one that cannot be decoded, reads as `failed`, so a new request can replace it. Deregistration keeps the field; a new enrollment is a new record without it.

**Capability record**: `StewardRecord.Capabilities` (`StewardCapabilityRecord`: `State` of `pending`, `declared` or `floor`, `ConnectionID`, `ConnectedAt`, `CommandTypes`, `SigningPayloadVersions`, `UpdatedAt`) is shared durable state, so any controller node reads the same record. `ResetCapabilities(stewardID, connectionID)` starts a connection's record as `pending`. `DeclareCapabilities(stewardID, connectionID, record)` is a compare-and-set on the stored connection ID: it applies only while that ID equals the argument and otherwise returns `applied=false` and leaves the record unchanged, so a late write from an old stream cannot overwrite a newer connection. Records written before the field existed read back with `Capabilities == nil`. The store holds the record only; it defines no capability semantics.

**Implementations**:
- `pkg/storage/providers/flatfile`: one JSON file per steward at `<root>/stewards/<stewardID>.json`. `ListStewards` is O(n) in the number of stewards — a known limitation for large fleets; prefer SQLite for fleets where query performance matters.
- `pkg/storage/providers/sqlite`: stewards stored in the `stewards` table; `ListStewardsByStatus` uses an indexed query on `status`. The capability record is a JSON `capabilities` column (empty = absent).
- `pkg/storage/providers/database`: stewards stored in the `steward_records` table with tenant row-level security; the capability record is a JSON `capabilities` column (empty = absent), and `DeclareCapabilities` holds a row lock for its compare and write.

**Fleet tracker**: `features/controller/fleet/fleet.HealthTracker` wraps a `StewardStore` for durable fields and keeps ephemeral per-process metrics (`HealthMetrics`) in-memory via a `sync.Map`.

`SessionStore` is implemented in story #662. It stores only `Persistent=true` sessions; ephemeral state (non-persistent sessions, rebuildable runtime values) uses `pkg/cache`. The `ConfigStore` interface returns `ErrNotSupported` from the SQLite provider — config storage targets the flat-file and PostgreSQL providers.

On Linux and macOS the SQLite provider creates the database file and its `-wal` / `-shm` side files `0600`. An existing database file keeps its current mode. Its `LogStore` keeps its data in a second file next to the configured one, with the same modes: `storage.sqlite_path` `/var/lib/cfgms/cfgms.db` gives `/var/lib/cfgms/cfgms-logs.db`. The controller's other SQLite databases (fleet DNA, run store, tag store, entity graph) are created with the same modes through `pkg/storage/sqlitefile`; the fleet DNA data directory is created `0700`.

Every connection to the SQLite business database waits up to 10 minutes for the write lock (`sqlitefile.LockWait`; 2 seconds while the run store empties the write-ahead log), because the controller compacts that file while it runs (see [Command Text in the Run Store](controller-operating-model.md#command-text-in-the-run-store)); the lock is not free before the compaction is over. A request to the API that can write does not wait for the lock: the controller refuses it after 5 seconds. A write that has to end earlier gets a context with a deadline and fails when it passes; if that happens just as the write takes effect, it is stored all the same. The stores of the runs and of the batch jobs do not pass a deadline on. SQLite does not wait for a transaction that has read before it writes: it fails as soon as another connection holds the lock. Such a transaction therefore takes the lock at its start, through `sqlitefile.InImmediateTx`. The schema initialization, which rarely has something to write, does so only after a first try that found the lock held.

### CommandStore (Issue #665; delivery lifecycle: Issue #3757, ADR-031 Decision 2)

`CommandStore` is the durable command dispatch state backend. It persists two
independent lifecycles on the same `CommandRecord`:

- **Execution status** (`Status`, Issue #665) — whether the *receiving steward*
  has executed the command: `pending` → `executing` → `completed` / `failed` /
  `cancelled`. Owned and transitioned by `features/steward/commands.Handler` on
  the steward side.
- **Delivery status** (`DeliveryStatus`, Issue #3757) — whether the command
  reached the steward: `pending` → `delivered` → `acknowledged`, with terminal
  failures recorded distinctly as `failed` or `rejected`. `delivered` means that the
  dispatching controller's send succeeded. A `sync_config` row skips it: it stays
  `pending` until the steward reports that it ran the sync and is then `acknowledged`
  (see [Controller operating model](controller-operating-model.md)). Owned and transitioned by the controller (e.g.
  `handleConfigPush` in `features/controller/api`).

The two are orthogonal: a record can be execution-`pending` and
delivery-`delivered` (sent to the steward, no outcome reported yet), or
execution-`completed` with delivery history irrelevant on the steward's own
copy of the record (a steward only ever writes its own execution status).

**Key design decisions**:
- Two tables: `commands`/`command_records` (current state) and
  `command_transitions` (immutable audit log of every *execution* status
  change, including initial creation as `pending`). `DeliveryStatus` changes are
  **not** written to `command_transitions` — that trail is scoped to
  `CommandStatus` only; `UpdateDeliveryStatus` updates `delivery_status` /
  `delivery_detail` in place.
- `GetCommandAuditTrail(commandID)` returns all execution-status transitions in
  chronological order — this record is immutable; only `PurgeExpiredRecords`
  can delete it (by age).
- `PurgeExpiredRecords(ctx, olderThan)` removes `completed`, `failed`, and
  `cancelled` records older than the threshold. `executing` and `pending`
  records are never purged.
- `CreateCommandRecords(ctx, records)` creates a batch of records in a single
  database transaction — every record commits, or none do. `handleConfigPush`
  uses this so a fan-out to N stewards produces one durable fact (all N
  delivery rows), never a partial set silently missing some stewards.
- `CreatePushAndCommandRecords(ctx, push, records)` extends that batch
  transaction to also write `push` (the `PushRecord` — the "config write") in
  the same commit: ADR-031 Decision 2's "a command/notification row commits in
  the same transaction as the state change that requires it." This is possible
  because `PushRecord` and `CommandRecord` are both persisted by the same SQL
  storage tier (the `database`/`sqlite` providers each open their own
  connection pool, but both point at the same physical database, so a
  transaction opened by either can write either table). Writes that live in a
  genuinely different pluggable provider — e.g. the entity-graph desired-state
  observation `handleConfigPush` also records — remain outside this seam and
  stay best-effort by design; central-provider pluggability means a SQL
  transaction cannot in general span an arbitrary second backend (the entity
  graph, or a git-backed `ConfigStore`), so the outbox's joint-commit guarantee
  is scoped to writes that share its own SQL tier. `handleConfigPush` passes
  `push` (nil when no `PushStore` is configured) and the per-steward delivery
  `records` (empty when no steward matched) to this single call instead of two
  independently-committing writes.
- `ListPendingDeliveries(ctx, stewardID, tenantChain)` returns every record
  targeting a steward whose `DeliveryStatus` is still `pending` — the set the
  drain on reconnect chooses from. Delivery to an offline endpoint is deferred,
  never lost. `tenantChain` is the steward's current tenant followed by its
  ancestors, leaf first. The caller builds it from the tenant hierarchy
  (`tenant.AncestorChain`, over `TenantStore.GetTenantPath`), because a tenant ID
  says nothing about its parents; when the hierarchy cannot be read the caller
  fails and lists nothing. The chain is mandatory and implementations must apply
  it in the query, as bound values compared for equality: results are limited to
  records labelled with a tenant of the chain, the only tenants a subtree push
  targeting that steward can have been issued under. `steward_id`
  alone is not a tenant boundary — the binding is mutable (steward move), so
  rows written under a previous tenant stay attached to the same `steward_id`,
  and neither backend compensates (the Postgres read path does not set
  `app.current_tenant`, whose absence makes the `command_records` SELECT policy
  permissive; SQLite has no RLS). An empty chain, or one that holds an empty ID,
  is refused with `ErrCommandTenantIDRequired` rather than widening the query.
- **Startup sweep — inverted under ADR-031 Decision 2.** Previously, restarting
  `features/steward/commands.Handler` with a configured `CommandStore` flipped
  *every* `executing` record to `failed` with error `"controller_restart"`,
  unconditionally. This inverted the "a restart never fails a queued delivery"
  requirement in spirit even though it operated on execution status, not
  delivery status, so the behavior is now bounded: only `executing` records
  whose `StartedAt` is older than `ExecutingRestartTimeout` (default 5 minutes)
  are failed; a record that started executing more recently than the timeout is
  left alone, since a fast restart may not have genuinely interrupted it.
  `pending` records are **never** queried or touched by the sweep at all — they
  were never mid-attempt, so a restart cannot have interrupted anything to fail.
  This is the steward-side half of "a controller restart never fails a queued
  delivery"; the controller-side half is structural: neither the `database` nor
  `sqlite` `CommandStore` implementation runs any sweep on its own — a `pending`
  `DeliveryStatus` row survives a controller restart unmodified because nothing
  ever touches it until a real delivery attempt or an explicit
  `UpdateDeliveryStatus` call changes it.
- The in-memory `executing` map in `Handler` retains only `context.CancelFunc`
  for in-flight cancellation — durable state is entirely in the store.

**Status values**: execution `pending` → `executing` → `completed` / `failed` /
`cancelled`. Delivery `pending` → `delivered` → `acknowledged`, `pending` →
`acknowledged` for a `sync_config` row, or `failed` / `rejected`. `acknowledged` and
`rejected` are never left again.

**Implementations**:
- `pkg/storage/providers/sqlite`: `commands` and `command_transitions` tables in
  the shared SQLite schema, including `delivery_status`/`delivery_detail`
  columns. Used both by the OSS controller composite and by each steward's own
  local command-execution store.
- `pkg/storage/providers/database`: `command_records` and `command_transitions`
  tables with tenant-scoped RLS, including `delivery_status`/`delivery_detail`
  columns. The controller-side outbox for deployments on the PostgreSQL
  business-data tier.
- `pkg/storage/providers/flatfile`, `git`: return `ErrNotSupported` — command
  dispatch/delivery state is business data, not config data, and flatfile is
  git-backed config storage only (`pkg/README.md` decision tree).

### ExecutionQueueStore (Issue #4528)

`pkg/storage/interfaces/business.ExecutionQueueStore` is the durable execution
queue that every controller node of a cluster dispatches from: pending script
runs, inline commands and steward actions, one entry per device. The store
selects and transitions entries on their columns (`execution_id`, `device_id`,
`param_hash`, `state`, `queued_at`, `expires_at`, `dispatched_at`,
`completed_at`).

**What the store holds.** One adapter, `run.NewSharedQueueStore`
(`features/controller/run`), encrypts `payload` with a key held in the secrets
provider and replaces the de-duplication value by a keyed hash before the store
sees either (see
[Execution Queue Entries at Rest](controller-operating-model.md#execution-queue-entries-at-rest)).
No column or index of an encrypted entry holds a parameter value. A store must not
interpret `payload`; it may only test for the field
`business.SealedExecutionQueueField`, which marks an encrypted one.

**Implementation**: `pkg/storage/providers/database`, table
`cfgms_execution_queue`. A queued entry is unique per device and `param_hash`
(a partial unique index). One execution has a different `param_hash` in each
stored format, so `Enqueue` also compares `AlternateParamHash`, the value of the
other format, which it never stores. Inserts for one device, and the
conversion of its older entries, run one at a time under a transaction-scoped
advisory lock, so when two nodes that write different formats enqueue the same
execution, one of them is refused.

**Upgrade from the older format.** A store that a node of an earlier version may share
also implements `business.ExecutionQueueUpgradeStore`:

- `SealedEntriesAllowed` tells the adapter whether it may write encrypted entries. The
  database store answers from the contract floor (`min_node_version` at 2 or above).
- `AllowSealedEntries` tries the pending contract step again. The adapter calls it from
  the maintenance cycle, so the change-over needs no restart.
- `ListOlderFormat` pages through the entries that are not encrypted, in any state,
  and `ReplaceOlderFormat` overwrites the payload and `param_hash` of one of them in
  a single statement that leaves its state and times alone.

A store that never held the older format does not implement the interface and is
given encrypted entries only.

## Run Store Command Text

The run store keeps the command text of an inline command run in `inline_content`
(`script_runs` in SQLite, `cfgms_script_runs` in PostgreSQL). A wrapper in
`features/controller/run` encrypts and opens it, with a key derived from the
execution queue's controller secret; the store sees only the column value. The
stored texts are converted in the background after an upgrade (see
[Command Text in the Run Store](controller-operating-model.md#command-text-in-the-run-store)).

Both stores implement `business.ScriptRunTextUpgradeStore`: `SealedTextAllowed` tells
the wrapper whether it may write encrypted texts, `AllowSealedText` tries to make that
so from the background conversion, `ListUnsealedText` pages through the other texts, and `ReplaceText` overwrites one that has not changed since it was read.
SQLite has one controller and always allows them; the database store answers from the
contract floor, as for the queue.

## Nonce Store Entries

A nonce store must not interpret an entry. A wrapper in `features/controller/run`
encrypts the pending records that `api.SealedNonceKeyPrefixes` names, with a key derived
from the execution queue's controller secret (see
[Pending Signature Records](controller-operating-model.md#pending-signature-records)).

`business.NonceStore.RemoveNoncesExpiredBefore` removes entries that expired and were
never consumed; the controller calls it in the background, for every provider. The
database store also implements `business.SealedNonceStore`: `SealedNoncesAllowed` is true
while no live node has a `SchemaVersion` below 6. It asks at each write and raises no
floor, because an entry lives for minutes. A store without the interface is given
encrypted entries only.

## Cleanup of Stored Executions

A workflow execution payload can hold a person's run signature (the key `run_signature`
in `run_origin`, and in its nested `by`). The controller removes it in the background from
the records of every tenant and status. It also shortens older error texts there: in the
error fields of a run and of its steps and retries, at any depth, a text with one of
`business.StoredErrorValueMarkers` gets the form of those written now. Error texts written
now name a condition or a template as the workflow's author wrote it, count the passes of a
for loop from 1, and name the run variable or the field of a step that was refused, not its
value. Nothing else in a record changes. A pass runs
when the controller starts, then every hour, and 5 minutes after a pass that failed. A
payload that contains the key or a marker and is not readable JSON, or whose `run_origin`
or nested `by` is no JSON object while the key is looked for, is left as it is; each pass
fails on it and logs a warning. The controller writes no such payload.

The SQLite and the database workflow execution store implement
`business.WorkflowExecutionCleanupStore`: `ListExecutionsContaining` pages through the
payloads that contain the bytes `"run_signature"` or a marker, and `ReplaceExecutionPayload`
overwrites a payload only while it has not changed since it was read.

A cluster needs no schema version for this, because the field is optional and an error is
free text. A later pass removes what an older node still writes.

On SQLite, SQL triggers on `workflow_executions` record in `script_run_text_erase` that the
database file has to be compacted when a payload that contains those bytes in its run
origin, or a marker in its errors, is changed or deleted, by whatever write: the
cleanup, a later state of the execution, or pruning. The first open of an older database
(schema version 7 of the SQLite provider) records it too. The script run store compacts
the file afterwards.

## Cleanup of Stored Log Entries

The controller brings older entries of the workflow engine, its API providers and the
webhook trigger in its own log files to the form of those written now (`workflow.PresentLogForm`): an entry names
variables and expressions, and a full error keeps its time, step, error and stack trace.
What entries written now do not have is cut or is `[removed]`. Every other entry stays byte for byte.

- **Which files.** Those of the configured directory and prefix, and those of the default
  directory (`/var/log/cfgms`, prefix `cfgms`) when the controller now logs elsewhere;
  rotated and compressed files too. Only names in the provider's own form count. The files
  of the entries that stewards send (prefix `steward-events`) are not among them.
- **When.** A pass runs when the controller starts, then every hour, and 5 minutes after a
  pass that failed in a way that the one before did not. A file that changed in the last hour waits for a later pass, because
  another process may still write to it; so does the last file of the process before a
  restart. The open file of this controller is rotated only when it had such an entry
  when the controller opened it. A file that has not changed since a pass is not read again until the controller restarts.
- **How a file is replaced.** The new content is written beside the file, synced, given the
  modification time and, except on Windows, the owner and mode of the file, and renamed
  over it. After a crash there is
  the old or the new file. A pass reads line by line and needs free space for one file.
- **What cannot be read.** A line that is no readable entry is shortened in its text. A
  damaged compressed file, or one with a line of more than 16 MiB, stays as it is. A warning
  names the first such files, or the directory when it cannot be listed. It is logged once
  for as long as every pass fails in the same way, and again after a restart.
- **Log and audit trail.** The first pass after a start, and each later one that changed an
  entry, has one log line and one audit entry `log_entries_cleaned` in the system tenant,
  with the number of changed entries (`entries_changed`) and nothing of their content.

Nothing is configured for this, and a node of the previous version can be started again.

## Trigger Store Configuration

A store must not interpret `business.TriggerRecord.ConfigPayload`. One that starts with
`business.SealedTriggerConfigPrefix` is encrypted; a wrapper in `features/controller/run`
encrypts and opens it with a key derived from the execution queue's controller secret
(see
[Trigger Configuration at Rest](controller-operating-model.md#trigger-configuration-at-rest)).

The SQLite and the database trigger store implement
`business.TriggerConfigUpgradeStore`: `SealedConfigAllowed` tells the wrapper whether it
may write encrypted configurations, `AllowSealedConfig` tries to make that so from the
background conversion, `ListUnsealedConfigs` pages through the other configurations by
trigger ID, and `ReplaceConfig` overwrites one that has not changed since it was read and
leaves `updated_at` and every other column alone. SQLite has one controller and always
allows them. SQL triggers on its table record in `script_run_text_erase` that the
database file has to be compacted when a configuration that is not encrypted is replaced
or deleted; the first open of a database with an older schema version records it too, for
trigger configurations as for stored executions. The database store answers from the contract floor
(`min_node_version` at 4 or above). A store without the interface is given encrypted
configurations only.

## Cluster Mode Provider Compatibility

Controllers in cluster mode require a storage backend that supports shared state across multiple concurrent controller nodes. Each storage provider and secrets provider declares this via `ClusterCapable() bool` on its respective interface (`StorageProvider`, `SecretProvider`).

### Storage providers

| Provider | `ClusterCapable()` | Reason |
|----------|--------------------|--------|
| `pkg/storage/providers/database` (PostgreSQL) | `true` | Postgres handles concurrent writers from multiple controller nodes via its transaction and locking model; the same DSN is accessible from all nodes. Also backs `pkg/session.Store` (`DatabaseSessionTokenStore`) for cluster-wide `cfg`/web session token validation (Issue #2775). |
| `pkg/storage/providers/flatfile` | `false` | Local filesystem — concurrent writes across nodes are not coordinated; last-writer-wins semantics are unsafe for multi-active cluster mode |
| `pkg/storage/providers/sqlite` | `false` | Single-file SQLite is node-local; no cross-node access or coordination |

### Secrets providers

| Provider | `ClusterCapable()` | Reason |
|----------|--------------------|--------|
| `pkg/secrets/providers/openbao` | `true` | OpenBao cluster exposes a shared KV service reachable by all controller nodes |
| `pkg/secrets/providers/sops` | `false` | Git-backed file store is node-local at runtime; no shared-state coordination |
| `pkg/secrets/providers/oskeychain` | `false` | Host OS keychain — per-host only, inaccessible from other nodes |
| `pkg/secrets/providers/steward` | `false` | Steward-local encrypted store on the endpoint host, not a controller backend |

The startup gate (sibling Story B) uses `ClusterCapable()` to reject misconfigured cluster deployments early, before any state is written.

## Schema evolution (N / N-1)

This section applies to the PostgreSQL provider (`pkg/storage/providers/database`)
only. The flat-file and SQLite providers are outside this contract.

During a rolling controller upgrade two revisions share one database: the revision
being rolled out (N) and the previous one (N-1). N-1 means the previous revision on
`develop`, not a release tag. Every schema change is built so both revisions run
against the same database at the same time, and so one version of rollback needs no
schema rollback.

### Versions and the floor

Each build carries two constants in `schema_version.go`, and the database records two
matching numbers in the single-row table `cfgms_schema_version`:

| Name | Where | Meaning |
|------|-------|---------|
| `SchemaVersion` | build constant | The schema version this build creates and expects. |
| `MinToleratedSchemaVersion` | build constant | The oldest recorded schema version this build still starts against. |
| `version` | `cfgms_schema_version` | The highest `SchemaVersion` any node has applied. It only rises. |
| `min_node_version` | `cfgms_schema_version` | The floor: the lowest node `SchemaVersion` that may still use the database. Only a contract step raises it. |

`SchemaVersion` also rises, without a table change, when a build becomes able to read
or write a new stored format, so that a build can tell when every node reads it.
Version 2 reads encrypted execution queue entries and encrypted command texts in the
script run store, and version 3 writes both. Version 4 reads encrypted trigger
configurations, and version 5 writes them. Version 6 reads encrypted nonce store entries,
and writes them while no node below it is live (Issue #7273).

Each node also reports its own `SchemaVersion` and `MinToleratedSchemaVersion` in the
shared node registry (`cfgms_node_registry.schema_required` and
`schema_min_tolerated`). `GET /api/v1/ha/cluster` returns them per node as
`schema_required` and `schema_min_tolerated` (see the
[REST API reference](../api/rest-api.md#get-apiv1hacluster)).

### The gate

`checkSchemaVersion` runs when the provider opens its connection pool, before any store
is created. In one transaction it creates the version record if absent, locks the row,
and refuses to continue when:

- the recorded `version` is below this build's `MinToleratedSchemaVersion`, or
- `min_node_version` is above this build's `SchemaVersion`.

A refusal returns an error wrapping `ErrSchemaVersionOutOfRange`; the pool is closed
and not cached, so the node does not start. Otherwise the gate raises `version` to this
build's `SchemaVersion` (never lowers it) and records that the node passed the gate
(`recent_gate_required`, `recent_gate_at`), so the contract guard can see a node that
has passed the gate but has not yet registered. A database with no recorded row counts
as version 0.

### The expand/contract rule

A schema change is one of two kinds. An expansion adds schema. A contraction removes,
renames or narrows it. The contract has four rules:

1. **Expand first, compatibly.** An expansion (a new table, a nullable or defaulted
   column, a new index, a new constraint added `NOT VALID`) ships first and must be
   readable and writable by the previous revision.
2. **Contract later.** A column, table, constraint, index or enum value is removed,
   renamed or narrowed only in a later schema version, as a `ContractStep`
   (`schema_contract.go`), after the last revision that reads or writes it.
3. **Backfill online.** Backfills run in small batches, are idempotent and resumable by
   selecting only unfilled rows, and are never one long transaction.
4. **No blocking locks.** No schema change takes a table lock that blocks live traffic
   across a rolling deploy:
   - a new index on an existing table uses `CREATE INDEX CONCURRENTLY`, as its own
     statement and never inside a transaction, because Postgres refuses
     `CREATE INDEX CONCURRENTLY` inside a transaction block. A store constructor issues
     it only in the online phase of `createSchemaUnderAdvisoryLockThenOnline`
     (`schema_advisory_lock.go`), never in a create phase. The build runs after the
     store's create phase and holds the store's schema advisory lock, which the helper
     takes by polling, so no session waits for that lock inside a statement while the
     build runs and no create phase of the store runs during it (see
     [Online index builds at start-up](#online-index-builds-at-start-up));
   - a new foreign key or check constraint is added `NOT VALID` and validated in a later
     statement; a unique or primary key constraint uses `USING INDEX` on an index built
     beforehand with `CONCURRENTLY`;
   - a table that the current schema version creates is exempt (it was empty when the
     statement ran), declared with a `schema:new-table` marker;
   - start-up DDL on row-level-security tables issues no policy DDL when nothing
     changed.

A failed `CREATE INDEX CONCURRENTLY` leaves an INVALID index. `CREATE INDEX IF NOT
EXISTS` then skips it, because the name exists. An invalid index must be dropped and
rebuilt as its own contract-class change; start-up does not repair it.

### Online index builds at start-up

A store constructor creates its schema under the store's session advisory lock, so
nodes that start together create a store's tables one at a time. A concurrent index
build waits for every session that holds an older snapshot, and a session blocked in
`SELECT pg_advisory_lock` holds one. A build run under a lock that another node waits
for in that way never returns: the waiter waits for the lock, the build waits for the
waiter, and Postgres sees no cycle, so nothing times out and every starting node stalls.

`createSchemaUnderAdvisoryLock` and `createSchemaUnderAdvisoryLockThenOnline` therefore
take the store's schema lock by polling `pg_try_advisory_lock` with a short sleep
between tries, never with a blocking `pg_advisory_lock`. The poll has no time limit
and ends when the constructor's context is cancelled. Between tries a waiting session
is idle and holds no snapshot, so it never holds back a build.
`createSchemaUnderAdvisoryLockThenOnline` runs a store's schema in two phases:

1. The create phase runs while the node holds the store's schema lock, then releases
   it.
2. The online phase runs the store's `CREATE [UNIQUE] INDEX CONCURRENTLY IF NOT EXISTS`
   statements, each as its own statement. A node first tries `pg_try_advisory_lock` on
   a second key, the online lock, which must differ from the schema lock. A node that
   does not obtain it skips the phase and starts without waiting for the index, which
   the node holding the online lock builds, so an index added this way is one the store
   does not depend on for correctness. The node that obtains it takes the schema lock
   again, by polling, and holds both locks for the build. Statements go through
   `lockSafe`, so a valid existing index issues nothing.

The build therefore runs after the store's create phase and holds the store's schema
lock. No session waits for that lock inside a statement while the build runs, and no
create phase of the store, with its table, policy or constraint DDL, runs during the
build: a node that starts during a build waits until it ends. The wait has no deadline,
as the build has none.

The create phase refuses a `CONCURRENTLY` statement: the executor its create function
receives returns an error naming the store and the online phase from `ExecContext` or
`QueryContext`, and issues nothing.

Stores that still take their schema lock inline, with a blocking `pg_advisory_lock`,
hold a snapshot while they wait, and a build waits for older snapshots of every session
in the database. A build can therefore wait briefly for a node blocked on another
store's schema lock; the holder of that lock never waits on the build, so the wait ends
when that store's create phase does. A store that takes its schema lock inline moves to
this helper in the change that gives it an online index.

`TestCreateSchemaThenOnline_ConcurrentStartOnFreshSchema` and
`TestCreateSchemaThenOnline_ConcurrentStartRealisticCreatePhase` start several nodes at
once on a fresh schema with a time limit,
`TestCreateSchemaThenOnline_QueuedNodesDuringBuild` queues create phases behind a
running build, and `TestCreateSchemaThenOnline_ConcurrentBuildInsideLockStalls` shows
that a build under a lock with a blocked waiter runs into the time limit.

### Contract steps and the floor

A `ContractStep` carries `Version`, `UnusedSince` (the contract marker), a description
and the statements. It is valid only when `1 <= UnusedSince < Version <= SchemaVersion`.
`ApplyContractSteps` runs after the gate, in ascending `Version` order, each step in its
own transaction under a 5 second `lock_timeout`. A step without statements only raises
the floor: it guards a stored format rather than a table shape. The production list
`contractSteps` holds two such steps. Version 3 with `UnusedSince` 2 must apply
before any node writes encrypted execution queue entries or, in the shared run store,
encrypted command texts. Version 5 with `UnusedSince` 4 must apply before any node writes
encrypted trigger configurations; while it is blocked, the formats of version 3 are not.

The floor is the marker. A step is applied only when no live node has a schema version
below `UnusedSince`. A node exactly at `UnusedSince` does not block, so N-1 beside N
keeps running and rollback by one version works. Applying a step raises
`min_node_version` to `UnusedSince`, so a node below the marker that starts later is
refused by the gate.

A step is blocked by:

- a live row in `cfgms_node_registry` with `schema_required` below `UnusedSince` (a row
  of 0, from a node that predates the column, blocks: the check fails closed), and
- a node that passed the gate within `business.NodeRegistryStaleAfter` (90 seconds)
  but has not registered yet.

A blocked step changes nothing, logs a warning and lets the node start. Nothing retries
it on a timer. It is retried on a later node start, once the older nodes' registry rows
have gone stale; the restarting node's own pre-restart row also blocks it for up to the
staleness window. A contract therefore ships a release after the expansion it follows.
The execution queue store, the script run store and the trigger store are the exception:
while one waits for its floor it tries the steps again itself (`allowSealedFormats`). Any other step failure (a statement error, a lock timeout) rolls the step back and
refuses the pool.

### Markers

| Marker | Form | Meaning |
|--------|------|---------|
| Contract (Go) | the statement is an element of the `Statements` field of a `ContractStep` literal | Declares a destructive statement with an integer-literal `UnusedSince`. |
| Contract (SQL) | `-- schema:contract unused-since=<n>` on the line before the statement in `migrations/*.sql` | Declares a destructive statement, with `1 <= n < SchemaVersion`. |
| New table | `// schema:new-table <table> since=<n>` (Go) or `-- schema:new-table <table> since=<n>` (SQL) directly above the statement | Exempts a statement on a table that the current schema version creates from the lock-hazard rules. Valid only while `since == SchemaVersion` and `SchemaVersion > 1`. |

A new-table marker is valid only when `since == SchemaVersion`, `SchemaVersion > 1`,
`testdata/table_versions_baseline.txt` records the table at version `since`, and the
statement targets that table. A new `CREATE TABLE` adds its own line with the current
`SchemaVersion` in the same change; existing lines are never edited, so a table recorded
at an earlier version can not be marked. A table recorded at version 1 can never carry
the marker. While `SchemaVersion` is 1 no marker is valid: a new table can carry one
only when the change that adds it records it at a `SchemaVersion` above 1.

A marker is refused once `SchemaVersion` rises above its `since`. The change that raises
`SchemaVersion` brings each marked statement to its online form; the lock-hazard baseline
is not a way around that, because it may only shrink. A unique index that the store
depends on becomes a named constraint in `CREATE TABLE` instead, under the same name, so
that a new table has it from the start and an existing one keeps its index. In a store constructor the online
form of an index is a `CREATE INDEX CONCURRENTLY` statement in the online phase of
`createSchemaUnderAdvisoryLockThenOnline`. The build runs after the store's create
phase and holds the store's schema advisory lock, which the helper takes by polling, so
no session waits for that lock inside a statement while the build runs and no create
phase of the store runs during it.

### Grandfathering

Two frozen baselines in `pkg/storage/providers/database/testdata` record the statements
that existed before the checks did:

- `destructive_baseline.txt`: three destructive statements.
- `lock_hazard_baseline.txt`: the existing `CREATE INDEX` statements that do not use
  `CONCURRENTLY`.

Both may only shrink. A line that matches no statement fails the check, so removing or
rewriting a statement forces removing its line. Adding a line is a reviewed exception. A
moved or edited statement is a new statement and needs a marker or the online form.

### How each control is enforced

Automatic:

| Control | Mechanism |
|---------|-----------|
| Version gate | `checkSchemaVersion` on every node start; refuses a node outside the recorded range. |
| Contract guard | `ApplyContractSteps` on every node start; blocks a step while a live or just-admitted older node needs the old shape. |
| Destructive-statement check | `TestSchemaContractCheck_CurrentTreePasses` scans every non-test `.go` file of the package and every `migrations/*.sql` file; a destructive statement without a contract marker, or not in the baseline, fails. |
| Lock-hazard check | `TestSchemaLockCheck_CurrentTreePasses` scans the same files for `CREATE INDEX` without `CONCURRENTLY`, `ADD CONSTRAINT` without `NOT VALID` or `USING INDEX`, and `CONCURRENTLY` inside a multi-statement literal or after `Begin`/`BeginTx`. A `CREATE TABLE` with no line in the table baseline also fails. |
| Lock-safe re-apply | `lockSafe` in `lock_safe_db.go` reads the catalog before `ADD COLUMN IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS` and `SET NOT NULL`, and issues nothing when it would change nothing. An up-to-date database re-apply takes none of these locks. |
| Create-phase guard | The executor `runCreatePhase` in `schema_advisory_lock.go` passes to a store's create function refuses, in `ExecContext` and `QueryContext`, any statement containing `CONCURRENTLY` outside comments, string literals, quoted identifiers and dollar-quoted bodies, and issues nothing for it; `lockSafe` keeps the guard outermost, so the refusal does not depend on the catalog. `QueryRowContext` (catalog reads) and the `*sql.DB` that `applyTenantRLSVia` reaches through the guard are not checked. It covers stores that use `createSchemaUnderAdvisoryLock` or `createSchemaUnderAdvisoryLockThenOnline`, not those that take their schema lock inline. `TestCreateSchemaThenOnline_CreatePhaseRefusesConcurrently` proves it. |
| Policy re-apply | `applyTenantRLS` in `rls_apply.go` compares a hash stored on each policy and issues no DDL in steady state; a real change runs in one transaction with `ALTER POLICY`. A node still running the older inline drop-and-create can open the deny-all window when it restarts. |
| Mixed-revision compat run | `scripts/check-schema-compat.sh` runs the base revision's database suite against the head revision's schema, and the head revision's suite against the base revision's schema. |

The compat run executes in the `postgres-integration` job of
`.github/workflows/cross-platform-build.yml`, which runs for a merge group and for a
manual dispatch, not on every pull request push. The static checks are Go tests in the
database provider package and run with its test suite.

Review-only:

- Rule 3 (backfills): batch size, idempotence and resumability are not checked by any
  tool.
- Rule 1 beyond what the existing test suites exercise: the compat run proves the two
  revisions pass each other's tests, not that every column access is compatible.
- Whether a contract step's `UnusedSince` names the right version.

The operator view of this contract is in the
[rolling cluster upgrade runbook](../operations/rolling-cluster-upgrade.md#mixed-version-rollout-n-and-n-1).

## References

- [ADR-003: Storage Data Taxonomy](decisions/003-storage-data-taxonomy.md) — authoritative design document
- [LICENSING.md](../../LICENSING.md) — licensing details and commercial FAQ
- [`pkg/storage/interfaces/README.md`](../../pkg/storage/interfaces/README.md) — current interface layout and reorganization plan
- [ADR-001: Central Provider Compliance Enforcement](decisions/001-central-provider-compliance-enforcement.md) — pluggable-by-default principle
