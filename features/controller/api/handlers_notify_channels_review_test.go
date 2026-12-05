// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// writeRawChannel stores an entry in the notify channel namespace exactly as given.
func writeRawChannel(t *testing.T, cs cfgconfig.ConfigStore, tenantID, id string, data []byte) {
	t.Helper()
	require.NoError(t, cs.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
		Key:  &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: notifyChannelConfigNamespace, Name: id},
		Data: data, Format: cfgconfig.ConfigFormatJSON, CreatedBy: "test", UpdatedBy: "test",
	}))
}

func rawChannelExists(t *testing.T, cs cfgconfig.ConfigStore, tenantID, id string) bool {
	t.Helper()
	entries, err := cs.ListConfigs(context.Background(), &cfgconfig.ConfigFilter{Namespace: notifyChannelConfigNamespace, Names: []string{id}})
	require.NoError(t, err)
	for _, e := range entries {
		if e.Key != nil && e.Key.TenantID == tenantID && e.Key.Name == id {
			return true
		}
	}
	return false
}

func TestNotifyChannels_NoResponseCarriesTheURLHash(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	admin := notifyAdmin("admin-1", runMSP)
	hash := hashNotifyURL(channelURL)

	created := f.create(admin, notifyChannelCreateRequest{Name: "ops", URL: channelURL})
	require.Equal(t, http.StatusCreated, created.Code)
	listed, _ := f.list(admin, "")
	require.Equal(t, http.StatusOK, listed.Code)
	ch := channelOf(t, created)
	removed := f.remove(admin, ch.ID)
	require.Equal(t, http.StatusOK, removed.Code)

	for name, body := range map[string]string{"create": created.Body.String(), "list": listed.Body.String(), "delete": removed.Body.String()} {
		assert.NotContains(t, body, hash, name)
		assert.NotContains(t, body, "url_hash", name)
		assert.NotContains(t, body, "secrettoken", name)
	}
	// The stored record keeps it: that is what the resolver matches.
	stored, err := f.store.Create(context.Background(), runMSP, "again", channelURL, "admin-1")
	require.NoError(t, err)
	assert.Equal(t, hash, stored.URLHash)
}

func TestNotifyChannels_DeleteMalformedIDIsNotFound(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	admin := notifyAdmin("admin-1", runMSP)
	f.createOK(admin, "", "ops", channelURL)
	for name, id := range map[string]string{
		"dot dot":      "..",
		"dot":          ".",
		"slash":        "a%2Fb",
		"too short":    "abcd",
		"too long":     strings.Repeat("a", 33),
		"non hex":      strings.Repeat("g", 32),
		"traversal":    "%2e%2e",
		"unknown good": strings.Repeat("0", 32),
	} {
		rec := f.remove(admin, id)
		// The router itself cleans a "." or ".." segment into a redirect before any
		// handler runs; every other malformed id reaches the handler's 404.
		assert.Contains(t, []int{http.StatusNotFound, http.StatusMovedPermanently}, rec.Code, name+": "+rec.Body.String())
	}
	assert.Len(t, f.stored(runMSP), 1)

	// Called directly (no router in front), a malformed id is the same 404 and never a 500.
	for _, id := range []string{"..", "a/b", "", strings.Repeat("z", 32)} {
		rec := callAs(f.srv.handleDeleteNotifyChannel, admin, http.MethodDelete, notifyChannelsPath+"/x", map[string]string{"id": id}, nil)
		assert.Equal(t, http.StatusNotFound, rec.Code, id)
		assert.Equal(t, "NOTIFY_CHANNEL_NOT_FOUND", codeOf(t, rec), id)
	}
}

func TestNotifyChannels_CorruptRecordDoesNotTakeRegistryDown(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	admin := notifyAdmin("admin-1", runMSP)
	good := f.createOK(admin, runClient1, "ops", channelURL)
	cs := f.store.configs

	badJSON, mismatched := strings.Repeat("a", 32), strings.Repeat("b", 32)
	writeRawChannel(t, cs, runClient1, badJSON, []byte("not json"))
	// Valid JSON whose body names another id than its storage key.
	writeRawChannel(t, cs, runClient1, mismatched, []byte(`{"id":"`+strings.Repeat("c", 32)+`","tenant_id":"`+runClient1+`","name":"x"}`))

	_, err := decodeNotifyChannel(&cfgconfig.ConfigEntry{Key: &cfgconfig.ConfigKey{TenantID: runClient1, Name: mismatched}, Data: []byte(`{"id":"other","tenant_id":"` + runClient1 + `"}`)})
	assert.ErrorIs(t, err, errNotifyChannelKeyMismatch)
	_, err = decodeNotifyChannel(&cfgconfig.ConfigEntry{Data: []byte(`{}`)})
	assert.ErrorIs(t, err, errNotifyChannelKeyMismatch, "no key at all")

	// List keeps working and shows the good channel only; the resolver still matches it.
	rec, listed := f.list(admin, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, []string{good.ID}, channelIDs(listed))
	ok, err := f.store.IsTenantChannel(context.Background(), runClient1, channelURL)
	require.NoError(t, err)
	assert.True(t, ok, "the resolver ignores the bad records and still answers for the good one")
	_, err = f.store.Create(context.Background(), runClient1, "second", channelOtherURL, "admin-1")
	require.NoError(t, err, "Create keeps working")

	// An admin outside the tenant cannot remove the bad record.
	outsider := notifyAdmin("other-admin", runOther)
	assert.Equal(t, http.StatusNotFound, f.remove(outsider, badJSON).Code)
	assert.True(t, rawChannelExists(t, cs, runClient1, badJSON))

	// The admin of the tenant's subtree removes both, by storage key, audited.
	for _, id := range []string{badJSON, mismatched} {
		rm := f.remove(admin, id)
		require.Equal(t, http.StatusOK, rm.Code, rm.Body.String())
		assert.False(t, rawChannelExists(t, cs, runClient1, id), "the unreadable entry is gone")
	}
	events := f.auditEntries(t, runClient1, notifyChannelAuditDelete)
	var ids []any
	for _, e := range events {
		ids = append(ids, e.Details["channel_id"])
		assert.Equal(t, runClient1, e.Details["tenant"])
	}
	assert.ElementsMatch(t, []any{badJSON, mismatched}, ids)
	assert.Len(t, f.stored(runClient1), 2, "the good channels are untouched")
}

// failingWriteStore passes everything through to a real config store and fails
// StoreConfig while armed.
type failingWriteStore struct {
	cfgconfig.ConfigStore
	fail atomic.Bool
}

func (s *failingWriteStore) StoreConfig(ctx context.Context, e *cfgconfig.ConfigEntry) error {
	if s.fail.Load() {
		return errors.New("disk full")
	}
	return s.ConfigStore.StoreConfig(ctx, e)
}

func TestNotifyChannels_CreateAuditsBeforeWrite(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	wrapped := &failingWriteStore{ConfigStore: f.store.configs}
	store, err := NewNotifyChannelStore(wrapped)
	require.NoError(t, err)
	f.srv.SetNotifyChannelStore(store)
	f.store = store
	admin := notifyAdmin("admin-1", runMSP)

	// The write fails after the audit event was recorded: a success event ahead of the
	// write, then a failure event correcting it, and no channel.
	wrapped.fail.Store(true)
	rec := f.create(admin, notifyChannelCreateRequest{Name: "ops", URL: channelURL})
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Empty(t, f.stored(runMSP))
	var results []business.AuditResult
	for _, e := range f.auditEntries(t, runMSP, notifyChannelAuditCreate) {
		results = append(results, e.Result)
	}
	assert.ElementsMatch(t, []business.AuditResult{business.AuditResultSuccess, business.AuditResultFailure}, results)
	wrapped.fail.Store(false)

	// With the audit trail stopped nothing is written and nothing is compensated.
	stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, f.srv.auditManager.Stop(stopCtx))
	rec = f.create(admin, notifyChannelCreateRequest{Name: "ops", URL: channelURL})
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "AUDIT_UNAVAILABLE", codeOf(t, rec))
	assert.Empty(t, f.stored(runMSP), "no audit, no write")
}

func TestNotifyChannelStore_CreateHookErrorWritesNothing(t *testing.T) {
	store, _ := newNotifyChannelStoreT(t)
	boom := errors.New("hook says no")
	var seen *NotifyChannel
	_, err := store.CreateWith(context.Background(), "msp-a", "ops", channelURL, "admin-1", func(c *NotifyChannel) error {
		seen = c
		return boom
	})
	require.ErrorIs(t, err, boom)
	require.NotNil(t, seen)
	assert.NotEmpty(t, seen.ID, "the id exists before the write so the event can name it")
	listed, err := store.List(context.Background(), []string{"msp-a"})
	require.NoError(t, err)
	assert.Empty(t, listed)
}

func TestNotifyChannelStore_ConcurrentCreatesHoldUniquenessAndCap(t *testing.T) {
	store, _ := newNotifyChannelStoreT(t)
	ctx := context.Background()

	var wg sync.WaitGroup
	var ok atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := store.Create(ctx, "msp-a", fmt.Sprintf("same-url-%d", i), channelURL, "admin-1"); err == nil {
				ok.Add(1)
			}
		}(i)
	}
	wg.Wait()
	assert.Equal(t, int32(1), ok.Load(), "the same URL registers once")

	ok.Store(0)
	for i := 0; i < notifyChannelMaxPerTenant+10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := store.Create(ctx, "client-1", fmt.Sprintf("c%d", i), fmt.Sprintf("https://hooks.example.com/%d", i), "admin-1"); err == nil {
				ok.Add(1)
			}
		}(i)
	}
	wg.Wait()
	assert.Equal(t, int32(notifyChannelMaxPerTenant), ok.Load(), "the cap holds within one store")
	listed, err := store.List(ctx, []string{"client-1"})
	require.NoError(t, err)
	assert.Len(t, listed, notifyChannelMaxPerTenant)
}

func TestNotifyChannelStore_NameRefusesHiddenCharacters(t *testing.T) {
	store, _ := newNotifyChannelStoreT(t)
	for name, n := range map[string]string{
		"newline":       "ops\nalerts",
		"escape":        "ops\x1b[31m",
		"nul":           "ops\x00",
		"tab":           "ops\talerts",
		"bidi override": "ops\u202egnp.exe",
		"bidi isolate":  "ops\u2066x",
		"zero width":    "ops\u200balerts",
		"bom":           "\ufeffops",
		"soft hyphen":   "ops\u00adalerts",
	} {
		_, err := store.Create(context.Background(), "msp-a", n, channelURL, "admin-1")
		assert.ErrorIs(t, err, ErrInvalidNotifyChannel, name)
	}
	_, err := store.Create(context.Background(), "msp-a", "Ops alerts (prod) - café 日本", channelURL, "admin-1")
	assert.NoError(t, err, "ordinary letters, spaces and punctuation stay allowed")
}
