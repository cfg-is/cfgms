// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

const (
	compactionPauseTenant  = "test-tenant-integration"
	compactionPauseToken   = "compaction-pause-token"
	compactionPausePending = "pending-compaction"
)

// heldCompaction is a started controller whose compaction has begun and cannot go on: from
// its start another connection holds the write lock of the database file, as a compaction
// does while it copies a large file.
type heldCompaction struct {
	srv    *Server
	stop   func()
	client *http.Client
	key    string
	// unlock releases the lock. ended gets the end of the compaction.
	unlock func()
	ended  chan controllerrun.CompactionEvent
}

func newHeldCompaction(t *testing.T) *heldCompaction {
	t.Helper()
	raw := make([]byte, 16)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	h := &heldCompaction{key: "compaction-pause-" + hex.EncodeToString(raw), ended: make(chan controllerrun.CompactionEvent, 1)}
	t.Setenv("CFGMS_SEED_TEST_API_KEYS", "1")
	t.Setenv("CFGMS_API_KEY_EAST", h.key)
	cfg := relayWiringConfig(t)
	// The run store that is replaced below has its own handle on the database file. It
	// closes after the controller has stopped; an open file cannot be removed on Windows.
	var replaced *controllerrun.Manager
	t.Cleanup(func() {
		if replaced != nil {
			assert.NoError(t, replaced.Close())
		}
		// SQLite removes the log with the last connection.
		assert.NoFileExists(t, cfg.Storage.SQLitePath+"-wal", "a handle on the database is still open")
	})
	h.srv, h.stop = relayWiringStart(t, cfg)
	mustCreateTenantForWiring(t, h.srv.storageManager.GetTenantStore(), compactionPauseTenant, compactionPauseTenant, "")
	h.addApprovedRegistration(t)

	caPEM, err := h.srv.certManager.GetCACertificate()
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(caPEM))
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}}
	t.Cleanup(transport.CloseIdleConnections)
	h.client = &http.Client{Transport: transport, Timeout: time.Minute}

	db, err := sqlitefile.Open(cfg.Storage.SQLitePath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	conn, err := db.Conn(context.Background())
	require.NoError(t, err)
	execute := func(statement string) error {
		_, err := conn.ExecContext(context.Background(), statement)
		return err
	}
	locked := false
	h.unlock = func() {
		if locked {
			locked = false
			assert.NoError(t, execute(`ROLLBACK`))
		}
	}
	// Before the controller stops, which would wait for the lock.
	t.Cleanup(func() { h.unlock(); _ = conn.Close() })

	// The controller's run store, built again as New builds it, looks at once whether the
	// file is to be compacted.
	replaced = h.srv.runManager
	replaced.StopConversion()
	require.NoError(t, execute(`INSERT INTO script_run_text_erase (id, compacted) VALUES (1, 0) ON CONFLICT (id) DO UPDATE SET compacted = 0`))
	hooks := h.srv.compactionHooks(logging.NewNoopLogger())
	observe := hooks.Observe
	started := make(chan error, 1)
	hooks.Observe = func(e controllerrun.CompactionEvent) {
		if e.State == controllerrun.CompactionStarted {
			err := execute(`BEGIN IMMEDIATE`)
			locked = err == nil
			started <- err
		}
		observe(e)
		if e.State != controllerrun.CompactionStarted {
			h.ended <- e
		}
	}
	h.srv.runManager = initializeRunManager(context.Background(), cfg, h.srv.storageManager, h.srv.executionQueue, h.srv.routerSecretStore, hooks, logging.NewNoopLogger())
	require.NotNil(t, h.srv.runManager)
	select {
	case err := <-started:
		require.NoError(t, err)
	case <-time.After(time.Minute):
		require.FailNow(t, "the compaction did not start")
	}
	return h
}

// addApprovedRegistration stores a registration that its steward claims with its next poll.
func (h *heldCompaction) addApprovedRegistration(t *testing.T) {
	t.Helper()
	ctx, now := context.Background(), time.Now().UTC()
	require.NoError(t, h.srv.storageManager.GetRegistrationTokenStore().SaveToken(ctx, &business.RegistrationTokenData{
		ID: "compaction-pause", Token: compactionPauseToken, TenantID: compactionPauseTenant, CreatedAt: now}))
	pending := h.srv.storageManager.GetPendingRegistrationStore()
	require.NoError(t, pending.AddPending(ctx, &business.PendingRegistrationEntry{
		PendingID: compactionPausePending, StewardID: "steward-compaction", TenantID: compactionPauseTenant,
		TokenStr: business.RegistrationTokenLookupKey(compactionPauseToken), RegisteredAt: now,
		ExpiresAt: now.Add(time.Hour), Status: business.PendingRegistrationStatusPending}))
	require.NoError(t, pending.UpdateStatus(ctx, compactionPausePending, business.PendingRegistrationStatusApproved))
}

func (h *heldCompaction) ask(t *testing.T, method, path string, header map[string]string) (code int, body string, took time.Duration) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, "https://"+h.srv.httpServer.GetListenAddr()+path, strings.NewReader("{}"))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	for name, value := range header {
		req.Header.Set(name, value)
	}
	start := time.Now()
	resp, err := h.client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	content, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	if resp.StatusCode == http.StatusServiceUnavailable {
		assert.NotEmpty(t, resp.Header.Get("Retry-After"))
	}
	return resp.StatusCode, string(content), time.Since(start)
}

func (h *heldCompaction) waitForEnd(t *testing.T) controllerrun.CompactionEvent {
	t.Helper()
	select {
	case e := <-h.ended:
		return e
	case <-time.After(time.Minute):
		require.FailNow(t, "the compaction did not end")
		return controllerrun.CompactionEvent{}
	}
}

// While the compaction holds the write lock, a change through the API is refused in time
// and not stored later, a read is answered, and no audit entry is lost, also with more
// events than the audit queue holds.
func TestServer_CompactionLosesNoChangeAndNoAuditEntry(t *testing.T) {
	h := newHeldCompaction(t)
	ctx := context.Background()
	pending := h.srv.storageManager.GetPendingRegistrationStore()
	status := func() string {
		entry, err := pending.GetPendingByID(ctx, compactionPausePending)
		require.NoError(t, err)
		return entry.Status
	}
	claim := func() (int, string, time.Duration) {
		return h.ask(t, http.MethodGet, "/api/v1/registration/status/"+compactionPausePending, map[string]string{"Authorization": "Bearer " + compactionPauseToken})
	}
	// An approved registration, stored before the lock was taken.
	require.Equal(t, business.PendingRegistrationStatusApproved, status())

	code, body, took := claim()
	assert.Equal(t, http.StatusServiceUnavailable, code, body)
	assert.Contains(t, body, "CHANGES_PAUSED")
	assert.Less(t, took, 15*time.Second, "within the write timeout of the server")
	code, body, _ = h.ask(t, http.MethodPost, "/api/v1/register", nil)
	assert.Equal(t, http.StatusServiceUnavailable, code, body)
	code, body, took = h.ask(t, http.MethodGet, "/api/v1/ha/status", map[string]string{"X-API-Key": h.key})
	assert.Equal(t, http.StatusOK, code, body)
	assert.Less(t, took, 15*time.Second)

	const events = 1500 // the audit queue holds 1024
	for i := range events {
		recordCtx, cancel := context.WithTimeout(ctx, compactionAuditTimeout)
		require.NoError(t, h.srv.auditManager.RecordEvent(recordCtx,
			audit.SystemEvent(audit.SystemTenantID, "during_compaction", fmt.Sprintf("event %d", i))))
		cancel()
	}
	flushCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	require.NoError(t, h.srv.auditManager.Flush(flushCtx))
	entries, err := h.srv.auditManager.QueryEntries(ctx, &business.AuditFilter{
		TenantID: audit.SystemTenantID, Actions: []string{"during_compaction"}, Limit: events + 1})
	require.NoError(t, err)
	assert.Len(t, entries, events, "stored while the lock is still held")
	require.Empty(t, h.ended)

	h.unlock()
	require.Equal(t, controllerrun.CompactionFinished, h.waitForEnd(t).State)
	assert.Equal(t, business.PendingRegistrationStatusApproved, status(), "the refused claim was not carried out")
	code, body, _ = claim()
	assert.NotEqual(t, http.StatusServiceUnavailable, code, body)
	assert.Equal(t, business.PendingRegistrationStatusClaimed, status())
}

// Stop ends a running compaction before anything else, so the steps after it do not wait
// for the lock and the audit trail still gets the end.
func TestServer_StopEndsTheCompactionFirst(t *testing.T) {
	h := newHeldCompaction(t)
	stopped := make(chan struct{})
	go func() { defer close(stopped); h.stop() }()
	end := h.waitForEnd(t) // the lock is still held
	assert.Equal(t, controllerrun.CompactionFailed, end.State)
	assert.Equal(t, controllerrun.CompactionReasonStopped, end.Reason)
	h.unlock()
	select {
	case <-stopped:
	case <-time.After(2 * time.Minute):
		require.FailNow(t, "the controller did not stop")
	}
	entries := compactionEntries(t, h.srv.auditManager)
	require.Contains(t, entries, auditActionCompactionFailed)
	assert.Equal(t, controllerrun.CompactionReasonStopped, entries[auditActionCompactionFailed].Details["reason"])
}
