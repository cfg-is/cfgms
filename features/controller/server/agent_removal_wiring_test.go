// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/agentremoval"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/cert"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func TestAgentRemovalConnectHook_UnboundDoesNothing(t *testing.T) {
	h := &agentRemovalConnectHook{logger: logging.NewNoopLogger()}
	assert.NoError(t, h.OnConnect(context.Background(), "steward-1"), "no service is bound yet")
}

func TestBindAgentRemovals_NoServiceBindsNothing(t *testing.T) {
	h := &agentRemovalConnectHook{logger: logging.NewNoopLogger()}
	// Without a command publisher there is no service and no hook target.
	svc := newAgentRemovals(nil, nil, nil, logging.NewNoopLogger())
	require.Nil(t, svc)
	bindAgentRemovals(nil, h, svc)
	require.Nil(t, h.target.Load())
	assert.NoError(t, (&Server{}).subscribeAgentRemovalEvents())
}

// New with a transport and a signer builds the service, gives it the audit
// recorder, and Start subscribes it to the steward events.
func TestServerNew_WiresAgentRemovals(t *testing.T) {
	srv := capWiringStart(t)
	t.Cleanup(func() { assert.NoError(t, srv.Stop()) })
	require.NotNil(t, srv.agentRemovals)
	assert.NotNil(t, srv.agentRemovals.Record)
	assert.NotNil(t, srv.agentRemovals.Publisher)
	assert.NoError(t, srv.agentRemovals.OnConnect(context.Background(), "no-such-steward"))
}

// removalWiringState waits until the steward's removal is in state.
func removalWiringState(t *testing.T, srv *Server, id string, state business.StewardRemovalState, why string) *business.StewardRecord {
	t.Helper()
	var record *business.StewardRecord
	require.Eventually(t, func() bool {
		got, err := srv.storageManager.GetStewardStore().GetSteward(context.Background(), id)
		record = got
		return err == nil && got.Removal != nil && got.Removal.State == state
	}, capWiringWait, capWiringTick, why)
	return record
}

// A removal asked for while a steward is offline is sent when it connects over
// the real control plane, started by its answer and finished by its report.
func TestServerNew_AgentRemovalOverTheControlPlane(t *testing.T) {
	srv := capWiringStart(t)
	id := capWiringRegister(t, srv)
	ctx := context.Background()

	// Note the service's later looks, so that the end of the test can see Stop end them.
	var mu sync.Mutex
	var stopped atomic.Int32
	set := 0
	srv.agentRemovals.After = func(d time.Duration, f func()) func() bool {
		mu.Lock()
		set++
		mu.Unlock()
		timer := time.AfterFunc(d, f)
		return func() bool {
			stopped.Add(1)
			return timer.Stop()
		}
	}

	record, err := srv.storageManager.GetStewardStore().GetSteward(ctx, id)
	require.NoError(t, err)
	removal, err := srv.agentRemovals.Request(ctx, record, agentremoval.Signature{Principal: "alice"})
	require.NoError(t, err)
	require.Equal(t, business.StewardRemovalPending, removal.State)

	st := capWiringConnect(t, srv, id, grpcCP.New(grpcCP.ModeClient,
		grpcCP.WithStewardCapabilities(grpcCP.LocalCapabilities(id, controlplaneTypes.FeatureRemoteRemoval))))
	sent := removalWiringState(t, srv, id, business.StewardRemovalSent,
		"the connect must send the removal (SlotAgentRemoval, agentRemovalConnectHook.Set)")

	require.NoError(t, st.provider.PublishEvent(ctx, &controlplaneTypes.Event{
		ID: "removal-answer", Type: controlplaneTypes.EventScriptCompleted, StewardID: id, Timestamp: time.Now(),
		CommandID: removal.ID + ".99", Details: map[string]interface{}{
			"execution_id": removal.ID, "verb": "steward.remove", "result_code": "ok",
		},
	}))
	removalWiringState(t, srv, id, business.StewardRemovalStarted,
		"the answer must reach the service (subscribeAgentRemovalEvents)")
	require.NotNil(t, sent.Removal.SentAt)

	// A look that is not due yet leaves a timer behind, which Stop must end.
	require.NoError(t, srv.agentRemovals.Deliver(ctx, id))
	mu.Lock()
	require.Positive(t, set)
	mu.Unlock()

	rec := postRemovalReport(t, srv, id, removal.ID)
	require.Equal(t, http.StatusNoContent, rec.Code,
		"the report route must reach the service (SetAgentRemovals): %s", rec.Body.String())
	done := removalWiringState(t, srv, id, business.StewardRemovalFinished, "the report must be recorded")
	assert.Equal(t, business.StewardStatusDeregistered, done.Status)

	before := stopped.Load()
	require.NoError(t, srv.Stop())
	assert.Greater(t, stopped.Load(), before, "Stop must close the removal service")
}

// postRemovalReport sends the report of a finished removal to the API server with
// a client certificate of the steward.
func postRemovalReport(t *testing.T, srv *Server, id, executionID string) *httptest.ResponseRecorder {
	t.Helper()
	issued, err := srv.certManager.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName: id, Organization: "CFGMS removal wiring test", ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	parsed, err := cert.ParseCertificateFromPEM(issued.CertificatePEM)
	require.NoError(t, err)
	body, err := json.Marshal(stewardremoval.Report{ExecutionID: executionID, Outcome: stewardremoval.OutcomeFinished})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, stewardremoval.ReportPath, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{parsed}}
	rec := httptest.NewRecorder()
	srv.httpServer.GetRouter().ServeHTTP(rec, req)
	return rec
}

// Without a certificate manager the chain has its own list, with the removal hook.
func TestNewConnectHooks_NoCertificateManagerStillDeliversRemovals(t *testing.T) {
	srv := capWiringStart(t)
	removals := &agentRemovalConnectHook{logger: logging.NewNoopLogger()}
	hooks, err := newConnectHooks(&controlPlaneInputs{logger: logging.NewNoopLogger(), storageManager: srv.storageManager,
		removalConnect: removals, repairConnect: &repairConnectHook{logger: logging.NewNoopLogger()}}, nil,
		srv.storageManager.GetStewardStore(), nil)
	require.NoError(t, err)
	assert.Contains(t, hooks.slotted, service.SlottedConnectHook{Slot: service.SlotAgentRemoval, Hook: removals})
}
