// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package storage implements the "storage" migrator for CFGMS controller data.
//
// The migrator covers all twelve storage stores through pkg/storage/interfaces
// using upsert semantics so that re-running the migration is idempotent:
//
//	cfg migrate --provider storage --from oss --to database
//
// Supported backend names: "oss" (flatfile+sqlite composite), "database" (Postgres).
// When invoked via the registry factory the backend configuration is read from
// the environment:
//
//	CFGMS_STORAGE_FLATFILE_ROOT   – flatfile root directory (oss backend)
//	CFGMS_STORAGE_SQLITE_PATH     – SQLite file path (oss backend)
//	CFGMS_STORAGE_CLUSTER_POSTGRES_DSN – Postgres DSN (database backend)
//	CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY – session-store HMAC key (database backend)
//
// For tests, callers should bypass the factory and use NewStorageMigrator directly
// with pre-built StorageManager instances.
package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/pkg/migrate"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"

	_ "github.com/cfgis/cfgms/pkg/storage/providers/database" // register database provider
	_ "github.com/cfgis/cfgms/pkg/storage/providers/flatfile" // register flatfile provider
	_ "github.com/cfgis/cfgms/pkg/storage/providers/sqlite"   // register sqlite provider
)

func init() {
	migrate.Register("storage", func(from, to string) (migrate.Migrator, error) {
		srcMgr, err := openBackend(from)
		if err != nil {
			return nil, fmt.Errorf("storage migrator: source backend %q: %w", from, err)
		}
		dstMgr, err := openBackend(to)
		if err != nil {
			// srcMgr already holds open flatfile/sqlite/Postgres handles (Issue
			// #4058) — close it before returning so a failed target-backend
			// open doesn't leak the source manager for the process's life.
			if closeErr := srcMgr.Close(); closeErr != nil {
				return nil, fmt.Errorf("storage migrator: target backend %q: %w (additionally failed to close source backend %q: %v)", to, err, from, closeErr)
			}
			return nil, fmt.Errorf("storage migrator: target backend %q: %w", to, err)
		}
		return NewStorageMigrator(srcMgr, dstMgr), nil
	})
}

// openBackend builds a StorageManager for the named backend using environment
// variables for configuration. Supported names: "oss", "database".
func openBackend(name string) (*interfaces.StorageManager, error) {
	switch name {
	case "oss":
		root := os.Getenv("CFGMS_STORAGE_FLATFILE_ROOT")
		if root == "" {
			return nil, fmt.Errorf("CFGMS_STORAGE_FLATFILE_ROOT must be set for oss backend")
		}
		sqlitePath := os.Getenv("CFGMS_STORAGE_SQLITE_PATH")
		if sqlitePath == "" {
			return nil, fmt.Errorf("CFGMS_STORAGE_SQLITE_PATH must be set for oss backend")
		}
		return interfaces.CreateOSSStorageManager(root, sqlitePath)
	case "database":
		dsn := os.Getenv("CFGMS_STORAGE_CLUSTER_POSTGRES_DSN")
		if dsn == "" {
			return nil, fmt.Errorf("CFGMS_STORAGE_CLUSTER_POSTGRES_DSN must be set for database backend")
		}
		hmacKey := os.Getenv("CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY")
		if hmacKey == "" {
			return nil, fmt.Errorf("CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY must be set for database backend")
		}
		return interfaces.CreateClusterStorageManager(dsn, hmacKey, nil)
	default:
		return nil, fmt.Errorf("unknown backend %q; supported: oss, database", name)
	}
}

// Option configures a StorageMigrator.
type Option func(*StorageMigrator)

// WithSkippedKinds marks the named record kinds as operator-acknowledged data-loss
// skips. A migration that would otherwise fail because the destination cannot accept
// these kinds proceeds without error, and the skipped counts appear in the returned
// MigrationReport.SkippedKinds map. The caller is responsible for explicitly naming
// every abandoned kind; any kind that has source records, is unsupported by the
// destination, and is not listed here fails the migration by default.
func WithSkippedKinds(kinds ...string) Option {
	return func(m *StorageMigrator) {
		for _, k := range kinds {
			m.skipKinds[k] = true
		}
	}
}

// StorageMigrator moves all controller storage data between two StorageManager
// backends using the pkg/storage/interfaces contracts. Both Plan and Run are
// idempotent; Run adds a post-import integrity check.
type StorageMigrator struct {
	src       *interfaces.StorageManager
	dst       *interfaces.StorageManager
	skipKinds map[string]bool // operator-acknowledged data-loss skips
}

// NewStorageMigrator returns a StorageMigrator that copies data from src to dst.
// Both managers must be non-nil; the caller is responsible for closing them.
// Use WithSkippedKinds to explicitly acknowledge kinds the destination cannot accept.
func NewStorageMigrator(src, dst *interfaces.StorageManager, opts ...Option) *StorageMigrator {
	if src == nil {
		panic("storage.NewStorageMigrator: src must not be nil")
	}
	if dst == nil {
		panic("storage.NewStorageMigrator: dst must not be nil")
	}
	m := &StorageMigrator{src: src, dst: dst, skipKinds: make(map[string]bool)}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// Plan exports all records from the source, validates that the destination can
// accept every kind present in the source (or that the operator has explicitly
// acknowledged the skip via WithSkippedKinds), and returns per-kind counts.
// No writes to the target are performed. Plan and Run apply identical capability
// checks, so an operator can learn about unmigratable kinds from the dry run
// rather than from a post-mortem.
func (m *StorageMigrator) Plan(ctx context.Context) (migrate.MigrationReport, error) {
	records, err := exportAll(ctx, m.src)
	if err != nil {
		return migrate.MigrationReport{}, fmt.Errorf("storage plan: export failed: %w", err)
	}
	counts := countByKind(records)
	if err := m.checkDestinationCapability(counts); err != nil {
		return migrate.MigrationReport{}, err
	}
	return migrate.MigrationReport{
		Counts:       counts,
		Errors:       make(map[string]error),
		SkippedKinds: m.countSkippedKinds(counts),
	}, nil
}

// Run exports all records from the source, applies the same destination-capability
// pre-flight check as Plan, imports supported records into the target with upsert
// semantics, and then verifies that per-kind counts match. A count mismatch or a
// capability pre-flight failure returns a non-nil error.
func (m *StorageMigrator) Run(ctx context.Context) (migrate.MigrationReport, error) {
	records, err := exportAll(ctx, m.src)
	if err != nil {
		return migrate.MigrationReport{}, fmt.Errorf("storage run: export failed: %w", err)
	}

	srcCounts := countByKind(records)

	// Pre-flight: fail loudly if the destination cannot accept any kind that the
	// source carries and that the operator has not explicitly acknowledged as a skip.
	if err := m.checkDestinationCapability(srcCounts); err != nil {
		return migrate.MigrationReport{}, err
	}

	toImport := filterSkippedKinds(records, m.skipKinds)
	if err := importAll(ctx, m.dst, toImport); err != nil {
		return migrate.MigrationReport{}, fmt.Errorf("storage run: import failed: %w", err)
	}

	// Integrity check: re-export from target and compare counts for all kinds
	// that the destination supports and that were not explicitly skipped.
	dstRecords, err := exportAll(ctx, m.dst)
	if err != nil {
		return migrate.MigrationReport{}, fmt.Errorf("storage run: integrity check export failed: %w", err)
	}
	dstCounts := countByKind(dstRecords)

	dstSupported := supportedKindsByManager(m.dst)

	var mismatch []string
	for kind, srcN := range srcCounts {
		if !dstSupported[kind] || m.skipKinds[kind] {
			continue
		}
		if dstN := dstCounts[kind]; dstN != srcN {
			mismatch = append(mismatch, fmt.Sprintf("%s: want %d got %d", kind, srcN, dstN))
		}
	}
	if len(mismatch) > 0 {
		sort.Strings(mismatch)
		return migrate.MigrationReport{Counts: srcCounts, Errors: make(map[string]error)},
			fmt.Errorf("storage migration integrity check failed: %v", mismatch)
	}

	return migrate.MigrationReport{
		Counts:       srcCounts,
		Errors:       make(map[string]error),
		SkippedKinds: m.countSkippedKinds(srcCounts),
	}, nil
}

// ─── kind constants ─────────────────────────────────────────────────────────

const (
	kindConfig              = "config"
	kindAudit               = "audit"
	kindRBACPermission      = "rbac_permission"
	kindRBACRole            = "rbac_role"
	kindRBACSubject         = "rbac_subject"
	kindRBACAssignment      = "rbac_role_assignment"
	kindRBACQuerySet        = "rbac_query_set"
	kindTenant              = "tenant"
	kindRegistrationToken   = "registration_token"
	kindSession             = "session"
	kindSteward             = "steward"
	kindCommand             = "command"
	kindTrigger             = "trigger"
	kindPush                = "push"
	kindIPTrust             = "ip_trust"
	kindRefreshPolicy       = "refresh_policy"
	kindPendingRefresh      = "pending_refresh"
	kindPendingRegistration = "pending_registration"
)

// ─── export ──────────────────────────────────────────────────────────────────

// exportAll reads every record from every supported store in mgr.
// Tenant records are exported first so that their IDs are available for
// IP-trust scoping.
func exportAll(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, error) {
	var out []migrate.Record

	// Tenants first — IDs needed for ip_trust scoping.
	tenantRecs, tenantIDs, err := exportTenants(ctx, mgr)
	if err != nil {
		return nil, err
	}
	out = append(out, tenantRecs...)

	cfgRecs, err := exportConfigs(ctx, mgr)
	if err != nil {
		return nil, err
	}
	out = append(out, cfgRecs...)

	auditRecs, err := exportAudit(ctx, mgr)
	if err != nil {
		return nil, err
	}
	out = append(out, auditRecs...)

	rbacRecs, err := exportRBAC(ctx, mgr)
	if err != nil {
		return nil, err
	}
	out = append(out, rbacRecs...)

	tokenRecs, err := exportRegistrationTokens(ctx, mgr)
	if err != nil {
		return nil, err
	}
	out = append(out, tokenRecs...)

	sessionRecs, err := exportSessions(ctx, mgr)
	if err != nil {
		return nil, err
	}
	out = append(out, sessionRecs...)

	stewardRecs, err := exportStewards(ctx, mgr)
	if err != nil {
		return nil, err
	}
	out = append(out, stewardRecs...)

	cmdRecs, err := exportCommands(ctx, mgr)
	if err != nil {
		return nil, err
	}
	out = append(out, cmdRecs...)

	trigRecs, err := exportTriggers(ctx, mgr)
	if err != nil {
		return nil, err
	}
	out = append(out, trigRecs...)

	pushRecs, err := exportPushes(ctx, mgr)
	if err != nil {
		return nil, err
	}
	out = append(out, pushRecs...)

	ipRecs, err := exportIPTrust(ctx, mgr, tenantIDs)
	if err != nil {
		return nil, err
	}
	out = append(out, ipRecs...)

	// Refresh-policy records are per-tenant; export after tenants so that the
	// tenant IDs are available for scoping (FK ordering).
	rpRecs, err := exportRefreshPolicies(ctx, mgr, tenantIDs)
	if err != nil {
		return nil, err
	}
	out = append(out, rpRecs...)

	prRecs, err := exportPendingRefresh(ctx, mgr)
	if err != nil {
		return nil, err
	}
	out = append(out, prRecs...)

	pendingRegRecs, err := exportPendingRegistrations(ctx, mgr)
	if err != nil {
		return nil, err
	}
	out = append(out, pendingRegRecs...)

	return out, nil
}

func marshal(v interface{}) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	return data, nil
}

func exportTenants(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, []string, error) {
	store := mgr.GetTenantStore()
	if store == nil {
		return nil, nil, nil
	}
	if init, ok := store.(interface{ Initialize(context.Context) error }); ok {
		if err := init.Initialize(ctx); err != nil {
			return nil, nil, fmt.Errorf("initialize tenant store: %w", err)
		}
	}
	tenants, err := store.ListTenants(ctx, &business.TenantFilter{})
	if err != nil {
		return nil, nil, fmt.Errorf("list tenants: %w", err)
	}
	tenants, err = sortParentFirst(tenants,
		func(t *business.TenantData) string { return t.ID },
		func(t *business.TenantData) string { return t.ParentID })
	if err != nil {
		return nil, nil, fmt.Errorf("sort tenants: %w", err)
	}
	recs := make([]migrate.Record, 0, len(tenants))
	ids := make([]string, 0, len(tenants))
	for _, t := range tenants {
		data, err := marshal(t)
		if err != nil {
			return nil, nil, err
		}
		recs = append(recs, migrate.Record{Kind: kindTenant, ID: t.ID, Data: data})
		ids = append(ids, t.ID)
	}
	return recs, ids, nil
}

// sortParentFirst orders items so that every item appears after its parent, at
// arbitrary recursive depth (tenants under storage.cluster's parent_id FK, RBAC
// roles under parent_role_id). Import targets on the database provider enforce
// these as foreign keys, so importing a child before its parent fails — the
// source stores' List* methods make no ordering guarantee (the flatfile
// provider returns directory-read order).
func sortParentFirst[T any](items []T, id, parentID func(T) string) ([]T, error) {
	byID := make(map[string]T, len(items))
	for _, item := range items {
		byID[id(item)] = item
	}

	sorted := make([]T, 0, len(items))
	placed := make(map[string]bool, len(items))
	remaining := items

	for len(remaining) > 0 {
		next := remaining[:0]
		progressed := false
		for _, item := range remaining {
			p := parentID(item)
			if _, parentKnown := byID[p]; p == "" || placed[p] || !parentKnown {
				sorted = append(sorted, item)
				placed[id(item)] = true
				progressed = true
				continue
			}
			next = append(next, item)
		}
		if !progressed {
			return nil, fmt.Errorf("cycle or unresolved parent chain among %d items", len(next))
		}
		remaining = next
	}
	return sorted, nil
}

func exportConfigs(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, error) {
	store := mgr.GetConfigStore()
	if store == nil {
		return nil, nil
	}
	entries, err := store.ListConfigs(ctx, &cfgconfig.ConfigFilter{})
	if err != nil {
		return nil, fmt.Errorf("list configs: %w", err)
	}
	recs := make([]migrate.Record, 0, len(entries))
	for _, e := range entries {
		data, err := marshal(e)
		if err != nil {
			return nil, err
		}
		id := configID(e)
		recs = append(recs, migrate.Record{Kind: kindConfig, ID: id, Data: data})
	}
	return recs, nil
}

func configID(e *cfgconfig.ConfigEntry) string {
	if e.Key == nil {
		return ""
	}
	return e.Key.String()
}

func exportAudit(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, error) {
	store := mgr.GetAuditStore()
	if store == nil {
		return nil, nil
	}
	entries, err := store.ListAuditEntries(ctx, &business.AuditFilter{})
	if err != nil {
		return nil, fmt.Errorf("list audit entries: %w", err)
	}
	recs := make([]migrate.Record, 0, len(entries))
	for _, e := range entries {
		data, err := marshal(e)
		if err != nil {
			return nil, err
		}
		recs = append(recs, migrate.Record{Kind: kindAudit, ID: e.ID, Data: data})
	}
	return recs, nil
}

func exportRBAC(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, error) {
	store := mgr.GetRBACStore()
	if store == nil {
		return nil, nil
	}
	recs, err := exportStore(ctx, store, kindRBACPermission, "RBAC", "list RBAC permissions",
		func() ([]*common.Permission, error) { return store.ListPermissions(ctx, "") },
		func(p *common.Permission) string { return p.Id })
	if err != nil {
		return nil, err
	}

	sets, err := exportStore(ctx, store, kindRBACQuerySet, "", "list RBAC query sets",
		func() ([]*business.QuerySet, error) { return store.ListQuerySets(ctx, "") },
		func(s *business.QuerySet) string { return s.ID })
	if err != nil {
		return nil, err
	}
	recs = append(recs, sets...)

	roles, err := store.ListRoles(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("list RBAC roles: %w", err)
	}
	roles, err = sortParentFirst(roles,
		func(r *common.Role) string { return r.Id },
		func(r *common.Role) string { return r.ParentRoleId })
	if err != nil {
		return nil, fmt.Errorf("sort RBAC roles: %w", err)
	}
	for _, r := range roles {
		data, err := marshal(r)
		if err != nil {
			return nil, err
		}
		recs = append(recs, migrate.Record{Kind: kindRBACRole, ID: r.Id, Data: data})
	}

	subjects, err := store.ListSubjects(ctx, "", common.SubjectType_SUBJECT_TYPE_UNSPECIFIED)
	if err != nil {
		return nil, fmt.Errorf("list RBAC subjects: %w", err)
	}
	for _, s := range subjects {
		data, err := marshal(s)
		if err != nil {
			return nil, err
		}
		recs = append(recs, migrate.Record{Kind: kindRBACSubject, ID: s.Id, Data: data})
	}

	assignments, err := store.ListRoleAssignments(ctx, "", "", "")
	if err != nil {
		return nil, fmt.Errorf("list RBAC role assignments: %w", err)
	}
	for _, a := range assignments {
		data, err := marshal(a)
		if err != nil {
			return nil, err
		}
		recs = append(recs, migrate.Record{Kind: kindRBACAssignment, ID: a.Id, Data: data})
	}

	return recs, nil
}

// exportStore lists every record of one store and maps it to a migrate.Record.
// A nil store means the backend has no such store: nothing to migrate. When
// initLabel is non-empty the store is initialized first if it supports it.
func exportStore[T any](ctx context.Context, store any, kind, initLabel, listLabel string, list func() ([]T, error), id func(T) string) ([]migrate.Record, error) {
	if store == nil {
		return nil, nil
	}
	if initLabel != "" {
		if err := initializeStore(ctx, store, initLabel); err != nil {
			return nil, err
		}
	}
	items, err := list()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", listLabel, err)
	}
	recs := make([]migrate.Record, 0, len(items))
	for _, item := range items {
		data, err := marshal(item)
		if err != nil {
			return nil, err
		}
		recs = append(recs, migrate.Record{Kind: kind, ID: id(item), Data: data})
	}
	return recs, nil
}

// initializeStore calls Initialize on stores that expose it.
func initializeStore(ctx context.Context, store any, label string) error {
	if init, ok := store.(interface{ Initialize(context.Context) error }); ok {
		if err := init.Initialize(ctx); err != nil {
			return fmt.Errorf("initialize %s store: %w", label, err)
		}
	}
	return nil
}

func exportRegistrationTokens(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, error) {
	store := mgr.GetRegistrationTokenStore()
	return exportStore(ctx, store, kindRegistrationToken, "registration token", "list registration tokens",
		func() ([]*business.RegistrationTokenData, error) {
			return store.ListTokens(ctx, &business.RegistrationTokenFilter{})
		},
		func(t *business.RegistrationTokenData) string { return t.Token })
}

func exportSessions(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, error) {
	store := mgr.GetSessionStore()
	return exportStore(ctx, store, kindSession, "session", "list sessions",
		func() ([]*business.Session, error) { return store.ListSessions(ctx, &business.SessionFilter{}) },
		func(s *business.Session) string { return s.SessionID })
}

// exportStewards lists deregistered stewards first. A destination that still holds one of them
// as live releases its device ID before a later steward with the same device ID is written.
func exportStewards(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, error) {
	store := mgr.GetStewardStore()
	return exportStore(ctx, store, kindSteward, "steward", "list stewards",
		func() ([]*business.StewardRecord, error) {
			recs, err := store.ListStewards(ctx)
			sort.SliceStable(recs, func(i, j int) bool {
				return recs[i].Status == business.StewardStatusDeregistered &&
					recs[j].Status != business.StewardStatusDeregistered
			})
			return recs, err
		},
		func(s *business.StewardRecord) string { return s.ID })
}

func exportCommands(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, error) {
	store := mgr.GetCommandStore()
	return exportStore(ctx, store, kindCommand, "", "list commands",
		func() ([]*business.CommandRecord, error) {
			return store.ListCommandRecords(ctx, &business.CommandFilter{})
		},
		func(c *business.CommandRecord) string { return c.ID })
}

func exportTriggers(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, error) {
	store := mgr.GetTriggerStore()
	return exportStore(ctx, store, kindTrigger, "", "list triggers",
		func() ([]*business.TriggerRecord, error) {
			return store.ListTriggers(ctx, business.TriggerStoreFilter{})
		},
		func(t *business.TriggerRecord) string { return t.ID })
}

// exportPushes exports the pending and in-progress push records, and the finished
// ones that a pending delivery row still names: that row is sent later only when its
// push record shows who made the push. The PushStore interface does not expose a
// list-all method, so other finished pushes are not migrated.
func exportPushes(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, error) {
	store := mgr.GetPushStore()
	return exportStore(ctx, store, kindPush, "", "get pending pushes",
		func() ([]*business.PushRecord, error) {
			pushes, err := store.GetPendingPushes(ctx)
			if err != nil {
				return nil, err
			}
			return appendPushesOwedDelivery(ctx, mgr.GetCommandStore(), store, pushes)
		},
		func(p *business.PushRecord) string { return p.ID })
}

// appendPushesOwedDelivery adds to pushes the record of every push that a pending
// delivery row names and pushes does not hold. A row whose push record is gone adds
// nothing.
func appendPushesOwedDelivery(ctx context.Context, commands business.CommandStore, store business.PushStore, pushes []*business.PushRecord) ([]*business.PushRecord, error) {
	if commands == nil {
		return pushes, nil
	}
	rows, err := commands.ListCommandRecords(ctx, &business.CommandFilter{})
	if err != nil {
		return nil, fmt.Errorf("list commands: %w", err)
	}
	seen := make(map[string]bool, len(pushes))
	for _, p := range pushes {
		seen[p.ID] = true
	}
	for _, row := range rows {
		id, _ := row.Payload["push_id"].(string)
		if id == "" || seen[id] || row.DeliveryStatus != business.DeliveryStatusPending {
			continue
		}
		seen[id] = true
		p, err := store.GetPush(ctx, id)
		if errors.Is(err, business.ErrPushNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("get push %s: %w", id, err)
		}
		pushes = append(pushes, p)
	}
	return pushes, nil
}

// exportIPTrust exports IP-trust entries for each of the given tenant IDs.
func exportIPTrust(ctx context.Context, mgr *interfaces.StorageManager, tenantIDs []string) ([]migrate.Record, error) {
	store := mgr.GetIPTrustStore()
	if store == nil {
		return nil, nil
	}
	var recs []migrate.Record
	for _, tid := range tenantIDs {
		entries, err := store.ListTrustedRanges(ctx, tid)
		if err != nil {
			return nil, fmt.Errorf("list ip trust ranges for tenant %s: %w", tid, err)
		}
		for _, e := range entries {
			data, err := marshal(e)
			if err != nil {
				return nil, err
			}
			id := tid + "/" + e.CIDR
			recs = append(recs, migrate.Record{Kind: kindIPTrust, ID: id, Data: data})
		}
	}
	return recs, nil
}

// exportRefreshPolicies exports the per-tenant refresh policy for each known
// tenant. GetPolicy returns a default when no explicit record exists, so the
// export is always one record per tenant — the count matches the tenant count.
func exportRefreshPolicies(ctx context.Context, mgr *interfaces.StorageManager, tenantIDs []string) ([]migrate.Record, error) {
	store := mgr.GetRefreshPolicyStore()
	if store == nil {
		return nil, nil
	}
	recs := make([]migrate.Record, 0, len(tenantIDs))
	for _, tid := range tenantIDs {
		p, err := store.GetPolicy(ctx, tid)
		if err != nil {
			return nil, fmt.Errorf("get refresh policy for tenant %s: %w", tid, err)
		}
		data, err := marshal(p)
		if err != nil {
			return nil, err
		}
		recs = append(recs, migrate.Record{Kind: kindRefreshPolicy, ID: tid, Data: data})
	}
	return recs, nil
}

// exportPendingRefresh exports all pending-refresh entries across all tenants.
func exportPendingRefresh(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, error) {
	store := mgr.GetPendingRefreshStore()
	if store == nil {
		return nil, nil
	}
	entries, err := store.ListPendingRefresh(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("list pending refresh entries: %w", err)
	}
	recs := make([]migrate.Record, 0, len(entries))
	for _, e := range entries {
		data, err := marshal(e)
		if err != nil {
			return nil, err
		}
		recs = append(recs, migrate.Record{Kind: kindPendingRefresh, ID: e.PendingID, Data: data})
	}
	return recs, nil
}

// exportPendingRegistrations exports registration entries across all tenants and
// all lifecycle statuses. ListAll (not ListPending, which is narrowed to
// status = "pending" as of Issue #3173) is used so that approved, claimed,
// denied, and expired entries survive the migration too.
func exportPendingRegistrations(ctx context.Context, mgr *interfaces.StorageManager) ([]migrate.Record, error) {
	store := mgr.GetPendingRegistrationStore()
	if store == nil {
		return nil, nil
	}
	if init, ok := store.(interface{ Initialize(context.Context) error }); ok {
		if err := init.Initialize(ctx); err != nil {
			return nil, fmt.Errorf("initialize pending registration store: %w", err)
		}
	}
	entries, err := store.ListAll(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("list pending registrations: %w", err)
	}
	recs := make([]migrate.Record, 0, len(entries))
	for _, e := range entries {
		data, err := marshal(e)
		if err != nil {
			return nil, err
		}
		recs = append(recs, migrate.Record{Kind: kindPendingRegistration, ID: e.PendingID, Data: data})
	}
	return recs, nil
}

// ─── import ──────────────────────────────────────────────────────────────────

// importAll writes all records to mgr using upsert semantics so that calling
// importAll twice with the same records yields the same final state.
func importAll(ctx context.Context, mgr *interfaces.StorageManager, records []migrate.Record) error {
	for i := range records {
		if err := importRecord(ctx, mgr, records[i]); err != nil {
			return fmt.Errorf("import %s/%s: %w", records[i].Kind, records[i].ID, err)
		}
	}
	return nil
}

func importRecord(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	switch rec.Kind {
	case kindConfig:
		return importConfig(ctx, mgr, rec)
	case kindAudit:
		return importAudit(ctx, mgr, rec)
	case kindRBACPermission, kindRBACRole, kindRBACSubject, kindRBACAssignment, kindRBACQuerySet:
		return importRBACRecord(ctx, mgr, rec)
	case kindTenant:
		return importTenant(ctx, mgr, rec)
	case "client_tenant":
		return fmt.Errorf("record kind %q was removed and cannot be imported", rec.Kind)
	case kindRegistrationToken:
		return importRegistrationToken(ctx, mgr, rec)
	case kindSession:
		return importSession(ctx, mgr, rec)
	case kindSteward:
		return importSteward(ctx, mgr, rec)
	case kindCommand:
		return importCommand(ctx, mgr, rec)
	case kindTrigger:
		return importTrigger(ctx, mgr, rec)
	case kindPush:
		return importPush(ctx, mgr, rec)
	case kindIPTrust:
		return importIPTrust(ctx, mgr, rec)
	case kindRefreshPolicy:
		return importRefreshPolicy(ctx, mgr, rec)
	case kindPendingRefresh:
		return importPendingRefresh(ctx, mgr, rec)
	case kindPendingRegistration:
		return importPendingRegistration(ctx, mgr, rec)
	default:
		return fmt.Errorf("unknown record kind %q", rec.Kind)
	}
}

// importRBACRecord writes one record of the RBAC store.
func importRBACRecord(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	switch rec.Kind {
	case kindRBACPermission:
		return importRBACPermission(ctx, mgr, rec)
	case kindRBACRole:
		return importRBACRole(ctx, mgr, rec)
	case kindRBACSubject:
		return importRBACSubject(ctx, mgr, rec)
	case kindRBACAssignment:
		return importRBACAssignment(ctx, mgr, rec)
	default:
		return importRBACQuerySet(ctx, mgr, rec)
	}
}

func importConfig(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetConfigStore()
	if store == nil {
		return fmt.Errorf("config store not available")
	}
	var entry cfgconfig.ConfigEntry
	if err := json.Unmarshal(rec.Data, &entry); err != nil {
		return fmt.Errorf("unmarshal config: %w", err)
	}
	return store.StoreConfig(ctx, &entry)
}

func importAudit(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetAuditStore()
	if store == nil {
		return fmt.Errorf("audit store not available")
	}
	var entry business.AuditEntry
	if err := json.Unmarshal(rec.Data, &entry); err != nil {
		return fmt.Errorf("unmarshal audit entry: %w", err)
	}
	// Audit entries are immutable. Check existence first to avoid
	// appending duplicate records in backends that do not deduplicate by ID
	// (e.g. the flatfile provider appends to a JSONL file).
	if existing, err := store.GetAuditEntry(ctx, entry.ID); err == nil && existing != nil {
		return nil
	}
	return store.StoreAuditEntry(ctx, &entry)
}

// importDecoded is the shared import path: nil-store check, optional store
// initialization, JSON decode into T, then the per-type store call. A nil store
// fails with unavailableMsg; decode failures read "unmarshal <decodeLabel>".
func importDecoded[T any](ctx context.Context, store any, unavailableMsg, initLabel, decodeLabel string, rec migrate.Record, apply func(*T) error) error {
	if store == nil {
		return errors.New(unavailableMsg)
	}
	if initLabel != "" {
		if err := initializeStore(ctx, store, initLabel); err != nil {
			return err
		}
	}
	var v T
	if err := json.Unmarshal(rec.Data, &v); err != nil {
		return fmt.Errorf("unmarshal %s: %w", decodeLabel, err)
	}
	return apply(&v)
}

const rbacUnavailable = "RBAC store not available"

func importRBACPermission(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetRBACStore()
	return importDecoded(ctx, store, rbacUnavailable, "RBAC", "permission", rec, func(perm *common.Permission) error {
		// Upsert by probing for the record first. Using a failed Store as the
		// existence probe would report the follow-up Update's error and hide why
		// the insert failed.
		if existing, err := store.GetPermission(ctx, perm.Id); err == nil && existing != nil {
			if err := store.UpdatePermission(ctx, perm); err != nil {
				return fmt.Errorf("update permission %s: %w", perm.Id, err)
			}
			return nil
		}
		if err := store.StorePermission(ctx, perm); err != nil {
			return fmt.Errorf("store permission %s: %w", perm.Id, err)
		}
		return nil
	})
}

func importRBACRole(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetRBACStore()
	return importDecoded(ctx, store, rbacUnavailable, "RBAC", "role", rec, func(role *common.Role) error {
		// Upsert by probing for the record first (see importRBACPermission).
		if existing, err := store.GetRole(ctx, role.Id); err == nil && existing != nil {
			if err := store.UpdateRole(ctx, role); err != nil {
				return fmt.Errorf("update role %s: %w", role.Id, err)
			}
			return nil
		}
		if err := store.StoreRole(ctx, role); err != nil {
			return fmt.Errorf("store role %s: %w", role.Id, err)
		}
		return nil
	})
}

func importRBACSubject(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetRBACStore()
	return importDecoded(ctx, store, rbacUnavailable, "RBAC", "subject", rec, func(subj *common.Subject) error {
		// Upsert by probing for the record first (see importRBACPermission).
		want := subj.QuerySetId
		if err := writeImportedSubject(ctx, store, subj); err != nil {
			return err
		}
		return checkImportedQuerySet(ctx, store, subj.Id, want)
	})
}

// writeImportedSubject stores subj, or updates the subject the destination holds.
func writeImportedSubject(ctx context.Context, store business.RBACStore, subj *common.Subject) error {
	if existing, err := store.GetSubject(ctx, subj.Id); err == nil && existing != nil {
		return updateImportedSubject(ctx, store, existing, subj)
	}
	if err := store.StoreSubject(ctx, subj); err != nil {
		return fmt.Errorf("store subject %s: %w", subj.Id, err)
	}
	return nil
}

// checkImportedQuerySet fails the migration of a subject whose stored own query set is
// not want, that of the source: the set limits what an account may ask.
func checkImportedQuerySet(ctx context.Context, store business.RBACStore, id, want string) error {
	stored, err := store.GetSubject(ctx, id)
	if err != nil {
		return fmt.Errorf("read subject %s after the write: %w", id, err)
	}
	if stored.QuerySetId != want {
		return fmt.Errorf("subject %s does not hold the query set of the source: source %q, destination %q",
			id, want, stored.QuerySetId)
	}
	return nil
}

// updateImportedSubject makes a subject the destination holds that of the source. An
// update keeps the stored own query set, so a set that differs is written apart.
func updateImportedSubject(ctx context.Context, store business.RBACStore, held, subj *common.Subject) error {
	// Read before the update, which may change the record held.
	previous := held.QuerySetId
	if err := store.UpdateSubject(ctx, subj); err != nil {
		return fmt.Errorf("update subject %s: %w", subj.Id, err)
	}
	if previous == subj.QuerySetId {
		return nil
	}
	if err := store.SetSubjectQuerySet(ctx, subj.Id, subj.TenantId, previous, subj.QuerySetId); err != nil {
		return fmt.Errorf("set the query set of subject %s: %w", subj.Id, err)
	}
	return nil
}

func importRBACAssignment(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetRBACStore()
	return importDecoded(ctx, store, rbacUnavailable, "RBAC", "role assignment", rec, func(a *common.RoleAssignment) error {
		// Check for existence to avoid duplicate-constraint violations.
		existing, err := store.ListRoleAssignments(ctx, a.SubjectId, a.RoleId, a.TenantId)
		if err != nil {
			return fmt.Errorf("list role assignments for subject %s role %s: %w", a.SubjectId, a.RoleId, err)
		}
		for _, ex := range existing {
			if ex.Id == a.Id {
				return nil // already present
			}
		}
		return store.StoreRoleAssignment(ctx, a)
	})
}

// importRBACQuerySet writes a custom query set with its version. A store creates
// a set at version 1 and then accepts the higher version as a change of it. A set
// the destination already holds is left when it is the same, so that a second run
// changes nothing, and is a conflict when it differs: the destination may be in use.
func importRBACQuerySet(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetRBACStore()
	return importDecoded(ctx, store, rbacUnavailable, "RBAC", "query set", rec, func(set *business.QuerySet) error {
		for _, word := range []string{set.ID, set.Name} {
			if shipped, like := business.ShippedQuerySetLike(word); like {
				return fmt.Errorf("query set %q: its ID or name is that of the shipped set %s", set.ID, shipped)
			}
		}
		held, err := store.GetQuerySet(ctx, set.ID)
		if errors.Is(err, business.ErrQuerySetNotFound) {
			first := *set
			first.Version = 1
			if err := store.StoreQuerySet(ctx, &first); err != nil {
				return fmt.Errorf("store query set %s: %w", set.ID, err)
			}
			held, err = &first, nil
		}
		if err != nil {
			return fmt.Errorf("get query set %s: %w", set.ID, err)
		}
		if !sameQuerySet(held, set) {
			return fmt.Errorf("query set %s: the destination holds another content under this ID; nothing was changed", set.ID)
		}
		if held.Version >= set.Version {
			return nil
		}
		if err := store.StoreQuerySet(ctx, set); err != nil {
			return fmt.Errorf("update query set %s: %w", set.ID, err)
		}
		return nil
	})
}

// sameQuerySet compares what a set grants and who owns it. The version is not
// compared: a run that stopped between the two writes of an import left version 1.
func sameQuerySet(a, b *business.QuerySet) bool {
	return a.TenantID == b.TenantID && a.Name == b.Name && a.Description == b.Description && a.AllowRaw == b.AllowRaw &&
		slices.Equal(a.FactKinds, b.FactKinds) && slices.Equal(a.Tables, b.Tables) &&
		slices.EqualFunc(a.Openings, b.Openings, sameQuerySetOpening)
}

// sameQuerySetOpening compares every field of two openings.
func sameQuerySetOpening(a, b business.QuerySetOpening) bool {
	return a.Table == b.Table && a.OpenedBy == b.OpenedBy && a.OpenedAt.Equal(b.OpenedAt) && a.Nonce == b.Nonce &&
		a.ExpiresAt.Equal(b.ExpiresAt) && bytes.Equal(a.CredentialID, b.CredentialID) &&
		bytes.Equal(a.AuthenticatorData, b.AuthenticatorData) && bytes.Equal(a.ClientDataJSON, b.ClientDataJSON) &&
		bytes.Equal(a.Signature, b.Signature)
}

func importTenant(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetTenantStore()
	if store == nil {
		return fmt.Errorf("tenant store not available")
	}
	if init, ok := store.(interface{ Initialize(context.Context) error }); ok {
		if err := init.Initialize(ctx); err != nil {
			return fmt.Errorf("initialize tenant store: %w", err)
		}
	}
	var t business.TenantData
	if err := json.Unmarshal(rec.Data, &t); err != nil {
		return fmt.Errorf("unmarshal tenant: %w", err)
	}
	if err := store.CreateTenant(ctx, &t); err != nil {
		if errors.Is(err, business.ErrTenantAlreadyExists) {
			return store.UpdateTenant(ctx, &t)
		}
		return err
	}
	return nil
}

func importRegistrationToken(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetRegistrationTokenStore()
	return importDecoded(ctx, store, "registration token store not available", "registration token", "registration token", rec, func(tok *business.RegistrationTokenData) error {
		if err := store.SaveToken(ctx, tok); err != nil {
			return store.UpdateToken(ctx, tok)
		}
		return nil
	})
}

func importSession(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetSessionStore()
	return importDecoded(ctx, store, "session store not available", "session", "session", rec, func(s *business.Session) error {
		if err := store.CreateSession(ctx, s); err != nil {
			return store.UpdateSession(ctx, s.SessionID, s)
		}
		return nil
	})
}

func importSteward(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetStewardStore()
	return importDecoded(ctx, store, "steward store not available", "steward", "steward", rec, func(s *business.StewardRecord) error {
		return store.ImportSteward(ctx, s)
	})
}

func importCommand(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetCommandStore()
	return importDecoded(ctx, store, "command store not available", "", "command", rec, func(cmd *business.CommandRecord) error {
		// Check existence before creating to avoid duplicate-constraint violations.
		if existing, err := store.GetCommandRecord(ctx, cmd.ID); err == nil && existing != nil {
			return nil // already present
		}
		return store.CreateCommandRecord(ctx, cmd)
	})
}

func importTrigger(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetTriggerStore()
	msg := fmt.Sprintf("trigger store not available in destination; acknowledge data loss with WithSkippedKinds(%q)", kindTrigger)
	return importDecoded(ctx, store, msg, "", "trigger", rec, func(tr *business.TriggerRecord) error {
		return store.StoreTrigger(ctx, tr)
	})
}

func importPush(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetPushStore()
	msg := fmt.Sprintf("push store not available in destination; acknowledge data loss with WithSkippedKinds(%q)", kindPush)
	return importDecoded(ctx, store, msg, "", "push", rec, func(p *business.PushRecord) error {
		// Check existence to avoid duplicate-constraint violations.
		if existing, err := store.GetPush(ctx, p.ID); err == nil && existing != nil {
			return nil // already present
		}
		if err := store.CreatePush(ctx, p); err != nil {
			return err
		}
		// Restore the original status if it was in_progress.
		if p.Status == business.PushStatusInProgress {
			return store.UpdatePushStatus(ctx, p.ID, p.Status)
		}
		return nil
	})
}

// importIPTrust adds each IP-trust entry to the target. AddTrustedRange is
// idempotent per its contract ("if the CIDR was previously revoked it is
// re-activated").
func importIPTrust(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetIPTrustStore()
	if store == nil {
		return fmt.Errorf("ip trust store not available")
	}
	var e business.IPTrustEntry
	if err := json.Unmarshal(rec.Data, &e); err != nil {
		return fmt.Errorf("unmarshal ip trust entry: %w", err)
	}
	if err := store.AddTrustedRange(ctx, e.TenantID, e.CIDR, e.PreSeeded); err != nil {
		return err
	}
	if e.Revoked {
		return store.RevokeTrustedRange(ctx, e.TenantID, e.CIDR)
	}
	return nil
}

func importRefreshPolicy(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetRefreshPolicyStore()
	if store == nil {
		return fmt.Errorf("refresh policy store not available in destination; acknowledge data loss with WithSkippedKinds(%q)", kindRefreshPolicy)
	}
	var policy business.RefreshPolicy
	if err := json.Unmarshal(rec.Data, &policy); err != nil {
		return fmt.Errorf("unmarshal refresh policy: %w", err)
	}
	return store.SetPolicy(ctx, &policy)
}

func importPendingRefresh(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetPendingRefreshStore()
	if store == nil {
		return fmt.Errorf("pending refresh store not available in destination; acknowledge data loss with WithSkippedKinds(%q)", kindPendingRefresh)
	}
	var entry business.PendingRefreshEntry
	if err := json.Unmarshal(rec.Data, &entry); err != nil {
		return fmt.Errorf("unmarshal pending refresh entry: %w", err)
	}
	// Check existence to avoid duplicate-constraint violations on idempotent re-run.
	if existing, err := store.GetPendingRefreshByID(ctx, entry.PendingID); err == nil && existing != nil {
		return nil // already present
	}
	return store.AddPendingRefresh(ctx, &entry)
}

func importPendingRegistration(ctx context.Context, mgr *interfaces.StorageManager, rec migrate.Record) error {
	store := mgr.GetPendingRegistrationStore()
	if store == nil {
		return fmt.Errorf("pending registration store not available in destination; acknowledge data loss with WithSkippedKinds(%q)", kindPendingRegistration)
	}
	if init, ok := store.(interface{ Initialize(context.Context) error }); ok {
		if err := init.Initialize(ctx); err != nil {
			return fmt.Errorf("initialize pending registration store: %w", err)
		}
	}
	var entry business.PendingRegistrationEntry
	if err := json.Unmarshal(rec.Data, &entry); err != nil {
		return fmt.Errorf("unmarshal pending registration entry: %w", err)
	}
	// AddPending has no sentinel error for duplicate PendingID, so we check
	// existence first to achieve idempotency on re-runs.
	existing, err := store.GetPendingByID(ctx, entry.PendingID)
	if errors.Is(err, business.ErrPendingRegistrationNotFound) {
		return store.AddPending(ctx, &entry)
	}
	if err != nil {
		return fmt.Errorf("get pending registration %s: %w", entry.PendingID, err)
	}
	// Already exists — re-sync the status, but only along a legal lifecycle
	// transition. Both store implementations overwrite the status column
	// unconditionally for every status except "claimed", so a blind resync
	// regresses any destination row that has advanced past the source snapshot
	// (an explicitly supported re-run mode, see the package doc).
	return resyncPendingRegistrationStatus(ctx, store, entry.PendingID, existing.Status, entry.Status)
}

// pendingRegistrationTerminalStatuses are the lifecycle states a registration
// never leaves. Moving a row out of one re-arms behaviour that must happen at
// most once: "claimed" → "approved" lets a steward still holding its token
// claim a second certificate for the same pending_id, "denied" → anything
// resurrects an operator-denied registration, and "expired" → anything revives
// an entry past its ExpiresAt quarantine deadline.
var pendingRegistrationTerminalStatuses = map[string]bool{
	business.PendingRegistrationStatusClaimed: true,
	business.PendingRegistrationStatusDenied:  true,
	business.PendingRegistrationStatusExpired: true,
}

// isKnownPendingRegistrationStatus reports whether s is one of the five defined
// lifecycle states.
func isKnownPendingRegistrationStatus(s string) bool {
	switch s {
	case business.PendingRegistrationStatusPending,
		business.PendingRegistrationStatusApproved,
		business.PendingRegistrationStatusClaimed,
		business.PendingRegistrationStatusDenied,
		business.PendingRegistrationStatusExpired:
		return true
	default:
		return false
	}
}

// resyncPendingRegistrationStatus moves an existing destination row from
// current towards want, applying only forward progress through the registration
// lifecycle (pending → approved → claimed | denied | expired). A destination
// already in a terminal state, or a source snapshot that would regress the
// destination back to "pending", is left untouched.
func resyncPendingRegistrationStatus(ctx context.Context, store business.PendingRegistrationStore, pendingID, current, want string) error {
	if current == want {
		return nil
	}
	if !isKnownPendingRegistrationStatus(current) {
		return fmt.Errorf("pending registration %s: destination has unrecognized status %q", pendingID, current)
	}
	if !isKnownPendingRegistrationStatus(want) {
		return fmt.Errorf("pending registration %s: source has unrecognized status %q", pendingID, want)
	}
	if pendingRegistrationTerminalStatuses[current] {
		// Destination has advanced past the source snapshot — keep its state.
		return nil
	}
	if want == business.PendingRegistrationStatusPending {
		// approved → pending would undo an operator decision.
		return nil
	}
	if current == business.PendingRegistrationStatusPending && want == business.PendingRegistrationStatusClaimed {
		// UpdateStatus("claimed") guards on AND status = 'approved', so a pending
		// row must be walked through approved first. Leaving it at "pending"
		// instead would invite an operator to approve a registration the steward
		// has already claimed, yielding a second certificate for one pending_id.
		// claimed_at is set by the store to the resync time; the source timestamp
		// is not settable through the interface and is only used as a marker.
		if err := store.UpdateStatus(ctx, pendingID, business.PendingRegistrationStatusApproved); err != nil {
			return fmt.Errorf("pending registration %s: advance to approved: %w", pendingID, err)
		}
	}
	if err := store.UpdateStatus(ctx, pendingID, want); err != nil {
		return fmt.Errorf("pending registration %s: set status %q: %w", pendingID, want, err)
	}
	return nil
}

// ─── helpers ─────────────────────────────────────────────────────────────────

func countByKind(records []migrate.Record) map[string]int {
	counts := make(map[string]int, 16)
	for _, r := range records {
		counts[r.Kind]++
	}
	return counts
}

// checkDestinationCapability returns an error if any source record kind with a
// non-zero count is unsupported by the destination and is not in the
// operator-acknowledged skip list. It also rejects skip acknowledgements for
// kinds the destination DOES support: skipping a supported kind would silently
// drop records that the destination could have received, which contradicts the
// explicit-acknowledgement contract. The error names each unsupported kind, its
// source count, and the destination provider so the operator has actionable
// information without needing to inspect the migration log.
func (m *StorageMigrator) checkDestinationCapability(counts map[string]int) error {
	supported := supportedKindsByManager(m.dst)
	dstProvider := m.dst.GetProviderName()
	var missing []string
	var superfluousSkips []string
	for kind, n := range counts {
		if n == 0 {
			continue
		}
		if supported[kind] {
			if m.skipKinds[kind] {
				// Skipping a kind the destination supports would silently drop
				// records that the destination could have received. Reject this
				// to prevent accidental loss of security-relevant data.
				superfluousSkips = append(superfluousSkips, kind)
			}
			continue
		}
		if m.skipKinds[kind] {
			continue
		}
		missing = append(missing, fmt.Sprintf("%s (%d record(s))", kind, n))
	}
	if len(superfluousSkips) > 0 {
		sort.Strings(superfluousSkips)
		return fmt.Errorf(
			"storage migration: WithSkippedKinds lists kind(s) [%s] that destination provider %q supports — "+
				"skipping a supported kind would silently drop migratable records; remove these kinds from the skip list",
			strings.Join(superfluousSkips, ", "), dstProvider)
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf(
		"storage migration: destination provider %q cannot accept %d record kind(s) "+
			"that the source contains: %s; "+
			"acknowledge the data loss by creating the migrator with WithSkippedKinds(...) "+
			"naming each abandoned kind",
		dstProvider, len(missing), strings.Join(missing, ", "))
}

// countSkippedKinds returns the per-kind source counts for kinds that are
// explicitly in the skip list, are not supported by the destination, and have
// at least one source record. Returns nil when no kinds are skipped.
func (m *StorageMigrator) countSkippedKinds(counts map[string]int) map[string]int {
	if len(m.skipKinds) == 0 {
		return nil
	}
	supported := supportedKindsByManager(m.dst)
	skipped := make(map[string]int)
	for kind, n := range counts {
		if n > 0 && m.skipKinds[kind] && !supported[kind] {
			skipped[kind] = n
		}
	}
	if len(skipped) == 0 {
		return nil
	}
	return skipped
}

// filterSkippedKinds returns a slice of records with all records of skipped kinds
// removed. Returns the original slice when skip is empty.
func filterSkippedKinds(records []migrate.Record, skip map[string]bool) []migrate.Record {
	if len(skip) == 0 {
		return records
	}
	out := make([]migrate.Record, 0, len(records))
	for _, r := range records {
		if !skip[r.Kind] {
			out = append(out, r)
		}
	}
	return out
}

// supportedKindsByManager returns the set of record kinds the manager's stores
// can accept. Kinds whose store is nil (backend does not support them) are omitted
// so that the integrity check does not flag expected data-skip as a mismatch.
func supportedKindsByManager(mgr *interfaces.StorageManager) map[string]bool {
	rbac := mgr.GetRBACStore() != nil
	return map[string]bool{
		kindConfig:              mgr.GetConfigStore() != nil,
		kindAudit:               mgr.GetAuditStore() != nil,
		kindRBACPermission:      rbac,
		kindRBACRole:            rbac,
		kindRBACSubject:         rbac,
		kindRBACAssignment:      rbac,
		kindRBACQuerySet:        rbac,
		kindTenant:              mgr.GetTenantStore() != nil,
		kindRegistrationToken:   mgr.GetRegistrationTokenStore() != nil,
		kindSession:             mgr.GetSessionStore() != nil,
		kindSteward:             mgr.GetStewardStore() != nil,
		kindCommand:             mgr.GetCommandStore() != nil,
		kindTrigger:             mgr.GetTriggerStore() != nil,
		kindPush:                mgr.GetPushStore() != nil,
		kindIPTrust:             mgr.GetIPTrustStore() != nil,
		kindRefreshPolicy:       mgr.GetRefreshPolicyStore() != nil,
		kindPendingRefresh:      mgr.GetPendingRefreshStore() != nil,
		kindPendingRegistration: mgr.GetPendingRegistrationStore() != nil,
	}
}
