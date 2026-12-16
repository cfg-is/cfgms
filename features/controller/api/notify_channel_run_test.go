// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// notifyReceiver is a real local HTTPS server standing in for a channel endpoint.
type notifyReceiver struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []map[string]any
}

func newNotifyReceiver(t *testing.T) *notifyReceiver {
	t.Helper()
	rcv := &notifyReceiver{}
	rcv.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		rcv.mu.Lock()
		rcv.bodies = append(rcv.bodies, body)
		rcv.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(rcv.Close)
	return rcv
}

func (r *notifyReceiver) received() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]map[string]any(nil), r.bodies...)
}

// newNotifyRunFixture is the workflow run fixture with the engine rebuilt the way
// the controller builds it for notify: the real resolver over the server's real
// notify channel store. Verification of the receiver's certificate stays on; the
// engine's client trusts the receiver's own generated certificate only, and may
// dial the loopback address because the receiver lives there.
func newNotifyRunFixture(t *testing.T, rcv *notifyReceiver) (*workflowRunFixture, *NotifyChannelStore) {
	t.Helper()
	f := newWorkflowRunFixture(t)
	store, err := NewNotifyChannelStore(f.raw)
	require.NoError(t, err)
	f.srv.SetNotifyChannelStore(store)

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rcv.Certificate().Raw})
	client := workflow.NewHTTPClient(workflow.HTTPClientConfig{AllowPrivateNetworks: true, RootCAPEM: caPEM})
	f.engine.Shutdown()
	f.engine = workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		workflow.WithNotifyChannels(f.srv.NotifyChannelResolver()), workflow.WithHTTPClient(client),
		workflow.WithContentPermissionLookup(workflowStepPermissionsIn(f.raw)))
	t.Cleanup(f.engine.Shutdown)
	f.srv.SetWorkflowHandler(NewWorkflowHandler(f.engine, f.trip, nil, logging.NewNoopLogger()))
	return f, store
}

func notifyRunStep(url string) workflow.Step {
	return workflow.Step{Name: "tell-ops", Type: workflow.StepTypeNotify,
		Notify: &workflow.NotifyConfig{URL: url, Title: "disk tidy done", Message: "ok", Severity: workflow.NotifySeverityInfo}}
}

// stageNotifyWorkflow stores and approves a pinned workflow whose only step notifies url,
// and begins a run for client-1.
func stageNotifyWorkflow(t *testing.T, f *workflowRunFixture, url string) string {
	t.Helper()
	stored := f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, notifyRunStep(url)))
	// A notify step runs only in a version a person set a list on (Epic #6900).
	setWorkflowPerms(t, f.raw, runMSP, stored, "workflow:notify")
	return f.beginOK(t, f.cred, runClient1, "ticket-1")
}

func assertNotifyRefused(t *testing.T, f *workflowRunFixture, rcv *notifyReceiver, runID string) {
	t.Helper()
	before := len(rcv.received())
	rec := f.start(runID, wfRunName, map[string]any{"version": "1.0.0"})
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
	assert.Equal(t, "WORKFLOW_NOT_RESTRICTED_SAFE", codeOf(t, rec))
	assert.Len(t, rcv.received(), before, "nothing may be delivered")

	// The route answers every restricted refusal with one code. Ask the same engine for
	// the violation, so the refusal is shown to come from the notify channel check and
	// from nothing else.
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, runClient1)
	_, err := f.engine.ExecuteRestrictedWorkflowWithOptions(ctx,
		workflow.Workflow{Name: wfRunName, Version: "1.0.0", Steps: []workflow.Step{notifyRunStep(rcv.URL)}}, nil,
		workflow.RestrictedRun{RunID: runID, GrantID: "grant-reason-check", Ceiling: runClient1}, workflow.RestrictedOptions{})
	var refused *workflow.RestrictedWorkflowError
	require.ErrorAs(t, err, &refused)
	require.Len(t, refused.Violations, 1)
	assert.Equal(t, workflow.StepTypeNotify, refused.Violations[0].Type)
	assert.Equal(t, "notify destination is not a tenant-configured channel", refused.Violations[0].Reason)
	assert.Len(t, rcv.received(), before, "nothing may be delivered")
}

// A grant-started pinned workflow delivers a notify step to a channel registered in the
// run tenant.
func TestNotifyChannelRun_DeliversToChannelOfRunTenant(t *testing.T) {
	rcv := newNotifyReceiver(t)
	f, store := newNotifyRunFixture(t, rcv)
	_, err := store.Create(context.Background(), runClient1, "ops", rcv.URL, "admin-1")
	require.NoError(t, err)
	runID := stageNotifyWorkflow(t, f, rcv.URL)

	resp := f.startOK(t, runID, wfRunName, "1.0.0", nil)
	ex := f.waitStatus(t, resp.ExecutionID, finished)
	require.Equal(t, workflow.StatusCompleted, ex.Status, "%v", ex.Error)
	assert.Equal(t, []string{"tell-ops"}, ranSteps(ex))

	got := rcv.received()
	require.Len(t, got, 1, "the notification reached the channel's server")
	assert.Equal(t, "disk tidy done", got[0]["title"])
	assert.Equal(t, wfRunName, got[0]["workflow"])
	assert.Equal(t, resp.ExecutionID, got[0]["execution_id"])
}

// A channel registered in the parent tenant, a sibling tenant or a child tenant is not the
// run tenant's channel: no inheritance in either direction.
func TestNotifyChannelRun_RefusedWhenRegisteredOnlyInAnotherTenant(t *testing.T) {
	for _, other := range []string{runMSP, runClient2, runSiteA, runOther} {
		t.Run(other, func(t *testing.T) {
			rcv := newNotifyReceiver(t)
			f, store := newNotifyRunFixture(t, rcv)
			_, err := store.Create(context.Background(), other, "ops", rcv.URL, "admin-1")
			require.NoError(t, err)
			runID := stageNotifyWorkflow(t, f, rcv.URL)
			assertNotifyRefused(t, f, rcv, runID)
		})
	}
}

func TestNotifyChannelRun_RefusedWhenNotRegistered(t *testing.T) {
	rcv := newNotifyReceiver(t)
	f, store := newNotifyRunFixture(t, rcv)
	_, err := store.Create(context.Background(), runClient1, "ops", rcv.URL+"/other-path", "admin-1")
	require.NoError(t, err)
	runID := stageNotifyWorkflow(t, f, rcv.URL)
	assertNotifyRefused(t, f, rcv, runID)
}

func TestNotifyChannelRun_RefusedAfterChannelDeleted(t *testing.T) {
	rcv := newNotifyReceiver(t)
	f, store := newNotifyRunFixture(t, rcv)
	ch, err := store.Create(context.Background(), runClient1, "ops", rcv.URL, "admin-1")
	require.NoError(t, err)
	runID := stageNotifyWorkflow(t, f, rcv.URL)

	resp := f.startOK(t, runID, wfRunName, "1.0.0", nil)
	require.Equal(t, workflow.StatusCompleted, f.waitStatus(t, resp.ExecutionID, finished).Status)
	require.Len(t, rcv.received(), 1)

	require.NoError(t, store.Delete(context.Background(), runClient1, ch.ID))
	assertNotifyRefused(t, f, rcv, runID)
}

// With no store wired the resolver the controller installs refuses every destination.
func TestNotifyChannelRun_RefusedWithoutStore(t *testing.T) {
	rcv := newNotifyReceiver(t)
	f, store := newNotifyRunFixture(t, rcv)
	_, err := store.Create(context.Background(), runClient1, "ops", rcv.URL, "admin-1")
	require.NoError(t, err)
	runID := stageNotifyWorkflow(t, f, rcv.URL)
	f.srv.SetNotifyChannelStore(nil)
	assertNotifyRefused(t, f, rcv, runID)
}

// A failed delivery reports scheme and host only, also on the grant-side execution
// reads: a grant holder must not read a webhook token out of a transport error.
func TestNotifyChannelRun_FailedDeliveryErrorCarriesNoPathOrQueryToGrantReads(t *testing.T) {
	const pathToken, queryToken = "PATHTOKEN-6490-abcdef", "QUERYTOKEN-6490-123456"
	dest := "https://notify-nohost.invalid/hooks/" + pathToken + "?key=" + queryToken
	rcv := newNotifyReceiver(t)
	f, store := newNotifyRunFixture(t, rcv)
	_, err := store.Create(context.Background(), runClient1, "ops", dest, "admin-1")
	require.NoError(t, err)
	runID := stageNotifyWorkflow(t, f, dest)

	resp := f.startOK(t, runID, wfRunName, "1.0.0", nil)
	ex := f.waitStatus(t, resp.ExecutionID, finished)
	require.Equal(t, workflow.StatusFailed, ex.Status)

	for name, path := range map[string]string{
		"read": f.runPath(runID, "/executions/"+resp.ExecutionID),
		"list": f.runPath(runID, "/executions"),
	} {
		rec := f.get(path, f.cred)
		require.Equal(t, http.StatusOK, rec.Code, name+": "+rec.Body.String())
		body := rec.Body.String()
		assert.Contains(t, body, "notify request failed", name)
		assert.Contains(t, body, "https://notify-nohost.invalid", name)
		assert.NotContains(t, body, pathToken, name)
		assert.NotContains(t, body, queryToken, name)
		assert.NotContains(t, body, "/hooks/", name)
	}
}

// A grant-started run of a version whose list no person set is received: its notify
// step is refused before any step runs, and nothing is delivered (Epic #6900).
func TestNotifyChannelRun_ReceivedVersionIsRefused(t *testing.T) {
	rcv := newNotifyReceiver(t)
	f, store := newNotifyRunFixture(t, rcv)
	_, err := store.Create(context.Background(), runClient1, "ops", rcv.URL, "admin-1")
	require.NoError(t, err)
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, notifyRunStep(rcv.URL)))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	rec := f.start(runID, wfRunName, map[string]any{"version": "1.0.0"})
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "STEP_NOT_PERMITTED", codeOf(t, rec))
	assert.Empty(t, rcv.received())
}

// A grant run whose version's list cannot be read is refused with 503, not a 500.
func TestNotifyChannelRun_UnreadableListIs503(t *testing.T) {
	rcv := newNotifyReceiver(t)
	f, store := newNotifyRunFixture(t, rcv)
	_, err := store.Create(context.Background(), runClient1, "ops", rcv.URL, "admin-1")
	require.NoError(t, err)
	stored := f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, notifyRunStep(rcv.URL)))
	tg, refusal := workflowPermsTarget(runMSP, stored)
	require.Nil(t, refusal)
	require.NoError(t, f.raw.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
		Key:  contentPermsKey(contentPermsKindWorkflow, runMSP, tg.id, tg.version),
		Data: []byte("{not json"), Format: cfgconfig.ConfigFormatJSON, Source: contentPermsSource,
	}))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	rec := f.start(runID, wfRunName, map[string]any{"version": "1.0.0"})
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "SERVICE_UNAVAILABLE", codeOf(t, rec))
}
