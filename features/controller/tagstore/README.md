# tagstore

Package `tagstore` provides a durable controller-side tag store keyed by steward ID.

## Purpose

Tags are controller-owned metadata assigned to stewards by operators. They are:

- **Controller-owned, not steward-reported.** The controller replaces a steward's DNA wholesale on every DNA refresh cycle (see `controller_service.go:SyncDNA`). Any tag written into `DNA.Attributes` would be clobbered on the next cycle. This store is the clobber-proof source of truth.
- **Durable across restarts.** Tags are persisted to a database and survive controller restarts.
- **Selector-safe.** Tag values are validated against `^[a-z0-9][a-z0-9-]{0,63}$` (lowercase alphanumeric, optionally followed by hyphens and alphanumerics, 1–64 chars total) so they are safe to use as selector operands without escaping.

## Where the tags are kept

`Store` is one type with the same methods for both kinds of storage.

| Deployment | Constructor | Storage |
|------------|-------------|---------|
| Single node | `NewFromDSN` | The SQLite file at `storage.sqlite_path` |
| Cluster | `NewShared` | The `business.StewardTagStore` of the storage manager (PostgreSQL), shared by all nodes |

`Close` of a shared store closes nothing: the storage manager owns the connection pool.

`TaggedFor` marks an entry that cannot be decoded as `Unreadable` and returns the others.

### Carry-over to the shared store

A cluster node that has a file at `storage.sqlite_path` adds the entries of its `steward_tags` table to the shared store at startup (`CarryOverFrom`). The controller does not start when that fails.

- Each state of a local row (steward ID, tags, update time) is carried over once. A tag removed through the shared store does not come back when the node starts again. A row changed afterwards, for example by a rollback to a build that uses the file, is carried over again.
- The shared entry becomes the union of both lists, sorted when the union adds a tag. When the steward already had a shared entry and the two lists differ, the node logs a warning with both lists and the stored one: a tag that was removed on another node can be back. Every other row that is carried over is logged with the same fields at info level.
- A steward without a shared entry gets the update time of its local row, or the current time when that time cannot be read. A list that the union does not change keeps its time.
- The local rows are not changed or deleted.

## API

```go
// Construct and initialize. In a cluster:
// store := tagstore.NewShared(storageManager.GetStewardTagStore(), logger)
store, err := tagstore.NewFromDSN("file:/var/lib/cfgms/tags.db", logger)
if err != nil { ... }
if err := store.Initialize(ctx); err != nil { ... }
defer store.Close()

// CRUD
store.Set(ctx, stewardID, []string{"env-prod", "region-eu"})
tags, err := store.Get(ctx, stewardID)
tags, err = store.Update(ctx, stewardID, func(current []string) ([]string, error) { ... })
store.Delete(ctx, stewardID)

// Tags of many stewards with the time each entry was last written.
tagged, err := store.TaggedFor(ctx, stewardIDs)
```

## Tag Format

`^[a-z0-9][a-z0-9-]{0,63}$`

- Starts with a lowercase letter or digit.
- Followed by 0–63 lowercase letters, digits, or hyphens.
- Total length 1–64 characters.
- No uppercase, underscores, dots, or spaces.

Examples: `env-prod`, `region-eu`, `role-web`, `zone1`.

## Wiring

The store is injected into `ControllerService` via `SetTagStore(store)` after server startup. Later stories access it via `controllerService.TagStore()`.

## Architecture

Tags survive DNA refresh because this store is separate from the DNA/steward-attributes path. The invariant: **admin sets tags here; DNA refresh never touches this store.**
