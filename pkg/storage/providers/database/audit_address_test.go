//go:build integration

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package database

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// auditAddressTexts are texts that the address of an entry can hold. The store gives each
// one back as it got it.
var auditAddressTexts = []string{
	"", "192.0.2.10", "2001:db8::1", "::c000:20c",
	"::ffff:192.0.2.11", "2001:0DB8:0000:0000:0000:0000:0000:0002", "fe80::1%eth0", "proxy.example.com",
}

func newAddressAuditStore(t *testing.T) business.AuditStore {
	t.Helper()
	db := setupTestDatabase(t)
	require.NoError(t, db.Close())
	store, err := (&DatabaseProvider{}).CreateAuditStore(getTestConfig())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	return store
}

// TestDatabaseAuditStore_AddressAndChanges writes entries with each address on each write
// path, with and without changes, and reads them back.
func TestDatabaseAuditStore_AddressAndChanges(t *testing.T) {
	store := newAddressAuditStore(t)
	ctx := context.Background()
	for path, write := range map[string]func(*business.AuditEntry) error{
		"entry": func(e *business.AuditEntry) error { return store.StoreAuditEntry(ctx, e) },
		"batch": func(e *business.AuditEntry) error { return store.StoreAuditBatch(ctx, []*business.AuditEntry{e}) },
		"chain": func(e *business.AuditEntry) error {
			return store.AppendChainedEntry(ctx, "chain", e, func(*business.AuditEntry) string { return "checksum" })
		},
	} {
		for i, address := range auditAddressTexts {
			for _, changes := range []*business.AuditChanges{nil, {After: map[string]interface{}{"name": "value"}}} {
				entry := &business.AuditEntry{
					ID: fmt.Sprintf("%s-%d-%t", path, i, changes != nil), TenantID: path, Timestamp: time.Now().UTC(),
					EventType: business.AuditEventAuthorization, Action: "read", UserID: "user", ResourceType: "resource",
					ResourceID: "one", Result: business.AuditResultSuccess, Source: "test", IPAddress: address,
					Changes: changes, SequenceNumber: uint64(2*i + 1),
				}
				if changes != nil {
					entry.SequenceNumber++
				}
				require.NoError(t, write(entry), "%s %q", path, address)
				got, err := store.GetAuditEntry(ctx, entry.ID)
				require.NoError(t, err)
				assert.Equal(t, address, got.IPAddress, path)
				assert.Equal(t, changes, got.Changes, "%s %q", path, address)
			}
		}
	}
}

// TestCreateAuditEntriesTable_AddsTheAddressText opens a database of a build that did not
// have ip_address_text, with an entry in it.
func TestCreateAuditEntriesTable_AddsTheAddressText(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	require.NoError(t, NewDatabaseSchemas().CreateAuditEntriesTable(ctx, db))
	insertRawAuditRow(t, db, "old", "tenant", 1)
	for _, statement := range []string{
		"UPDATE audit_entries SET ip_address = '192.0.2.10', version = '1.0'", "ALTER TABLE audit_entries DROP COLUMN ip_address_text",
	} {
		_, err := db.ExecContext(ctx, statement)
		require.NoError(t, err)
	}

	store, err := (&DatabaseProvider{}).CreateAuditStore(getTestConfig())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	got, err := store.GetAuditEntry(ctx, "old")
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.10", got.IPAddress)
}
