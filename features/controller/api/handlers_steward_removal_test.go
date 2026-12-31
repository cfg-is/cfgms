// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/agentremoval"
	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// removalSteward is offline: only the durable store knows it.
const removalSteward = "steward-removal-1"

// notingPublisher notes what the removal service publishes through the real
// command publisher.
type notingPublisher struct {
	agentremoval.Publisher
	mu     sync.Mutex
	params []map[string]interface{}
}

func (p *notingPublisher) PublishCommandWithID(ctx context.Context, commandID, stewardID string, cmdType cpTypes.CommandType, params map[string]interface{}) error {
	p.mu.Lock()
	p.params = append(p.params, params)
	p.mu.Unlock()
	return p.Publisher.PublishCommandWithID(ctx, commandID, stewardID, cmdType, params)
}

// failingStore is the real steward store with the failures a test switches on.
type failingStore struct {
	business.StewardStore
	fail      bool // the retirement of a steward
	failRead  bool
	failWrite bool   // a removal write
	loseWrite bool   // a removal write lost to another writer
	failsFor  string // the steward whose removal write fails
	onWrite   func() // runs before each removal write
	// beforeRetire runs once, right before the status of a steward changes.
	beforeRetire func()
}

var errStoreUnavailable = errors.New("store unavailable")

func (s *failingStore) DeregisterSteward(ctx context.Context, id string) error {
	if s.fail {
		return errStoreUnavailable
	}
	return s.StewardStore.DeregisterSteward(ctx, id)
}

func (s *failingStore) TransitionStewardStatus(ctx context.Context, id string, status business.StewardStatus, from ...business.StewardStatus) (bool, error) {
	if s.fail {
		return false, errStoreUnavailable
	}
	if act := s.beforeRetire; act != nil {
		s.beforeRetire = nil
		act()
	}
	return s.StewardStore.TransitionStewardStatus(ctx, id, status, from...)
}

func (s *failingStore) GetSteward(ctx context.Context, id string) (*business.StewardRecord, error) {
	if s.failRead {
		return nil, errStoreUnavailable
	}
	return s.StewardStore.GetSteward(ctx, id)
}

func (s *failingStore) CompareAndSetRemoval(ctx context.Context, id string, revision int64, next business.StewardRemoval) (*business.StewardRemoval, bool, error) {
	if s.onWrite != nil {
		s.onWrite()
	}
	switch {
	case s.failWrite || id == s.failsFor:
		return nil, false, errStoreUnavailable
	case s.loseWrite:
		return nil, false, nil
	}
	return s.StewardStore.CompareAndSetRemoval(ctx, id, revision, next)
}

type removalNode struct {
	*actionNode
	store     *failingStore
	pending   business.PendingRefreshStore
	publisher *notingPublisher
}

// newRemovalNode wires server with real stores, a real publisher over the memory
// control plane and the real removal service, and one offline steward of msp-a.
func newRemovalNode(t *testing.T, server *Server) *removalNode {
	t.Helper()
	ctx := context.Background()
	durable, _ := newTestStewardDurableStore(t)
	store := &failingStore{StewardStore: durable}
	server.SetStewardStore(store)
	server.controllerService.SetStewardStore(store)
	pending := pkgtesting.SetupTestStorage(t).GetPendingRefreshStore()
	require.NotNil(t, pending)
	server.SetPendingRefreshStore(pending)

	plane := memory.New(memory.ModeServer)
	require.NoError(t, plane.Initialize(ctx, map[string]interface{}{"bus": memory.NewBus()}))
	require.NoError(t, plane.Start(ctx))
	t.Cleanup(func() { _ = plane.Stop(context.Background()) })
	real, err := commands.New(&commands.Config{ControlPlane: plane, Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	publisher := &notingPublisher{Publisher: real}
	server.SetAgentRemovals(&agentremoval.Service{
		Store:     store,
		Publisher: publisher,
		Features:  commands.NewCapabilityResolver(registry.NewRegistry(), store, logging.NewNoopLogger()),
		Record:    server.RecordAgentRemoval,
		Logger:    logging.NewNoopLogger(),
	})

	router := mux.NewRouter()
	registerStewardActionRoutes(server, router)
	registerStewardRemovalRoutes(server, router)
	router.HandleFunc("/stewards", server.handleListStewards).Methods("GET")
	router.HandleFunc("/stewards/{id}", server.handleGetSteward).Methods("GET")

	n := &removalNode{actionNode: &actionNode{t: t, server: server, router: router}, store: store, pending: pending, publisher: publisher}
	n.addSteward(removalSteward, saTenant, business.StewardStatusLost)
	return n
}

func newRemovalX509Node(t *testing.T) *removalNode {
	t.Helper()
	server := setupTestServer(t)
	server.certManager = newTLSTestCertManager(t)
	seedScopeTenants(t, server)
	return newRemovalNode(t, server)
}

func (n *removalNode) addSteward(id, tenantID string, status business.StewardStatus) {
	n.t.Helper()
	require.NoError(n.t, n.store.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: id, DeviceID: "device-" + id, TenantID: tenantID, Status: status,
		RegisteredAt: time.Now().Add(-time.Hour),
	}))
}

func (n *removalNode) record(id string) *business.StewardRecord {
	n.t.Helper()
	rec, err := n.store.GetSteward(context.Background(), id)
	require.NoError(n.t, err)
	return rec
}

// removalBody is a removal request for stewardID signed with an operator certificate.
func (n *removalNode) removalBody(stewardID string, o actionOpts) map[string]interface{} {
	n.t.Helper()
	o.steward = stewardID
	body := n.signAction(stewardRemovalAction(stewardID), map[string]interface{}{}, o).body
	return body
}

func (n *removalNode) postRemoval(p *Principal, stewardID string, body interface{}) *httptest.ResponseRecorder {
	n.t.Helper()
	return n.do(http.MethodPost, "/stewards/"+stewardID+"/removal", p, body)
}

func (n *removalNode) request(stewardID string) *AgentRemovalView {
	n.t.Helper()
	rec := n.postRemoval(actionPrincipal(testSignerAccountID), stewardID, n.removalBody(stewardID, actionOpts{}))
	require.Equal(n.t, http.StatusAccepted, rec.Code, rec.Body.String())
	var resp struct {
		Data AgentRemovalView `json:"data"`
	}
	require.NoError(n.t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return &resp.Data
}

func (n *removalNode) steward(id string) StewardInfo {
	n.t.Helper()
	rec := n.do(http.MethodGet, "/stewards/"+id, actionPrincipal(testSignerAccountID), nil)
	require.Equal(n.t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data StewardInfo `json:"data"`
	}
	require.NoError(n.t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data
}

// stewardCert issues a client certificate with stewardID as its CommonName.
func (n *removalNode) stewardCert(stewardID string) *cert.Certificate {
	n.t.Helper()
	issued, err := n.server.certManager.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName: stewardID, Organization: "Test CFGMS", ClientID: stewardID, ValidityDays: 1,
	})
	require.NoError(n.t, err)
	return issued
}

// report sends body to the report route of the real router, with certificate c.
func (n *removalNode) report(c *cert.Certificate, body interface{}) *httptest.ResponseRecorder {
	n.t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(n.t, err)
	req := httptest.NewRequest(http.MethodPost, stewardremoval.ReportPath, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if c != nil {
		parsed, err := cert.ParseCertificateFromPEM(c.CertificatePEM)
		require.NoError(n.t, err)
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{parsed}}
	}
	rec := httptest.NewRecorder()
	n.server.router.ServeHTTP(rec, req)
	return rec
}

func finishedReport(id string) stewardremoval.Report {
	return stewardremoval.Report{ExecutionID: id, Outcome: stewardremoval.OutcomeFinished, Left: []string{"a log folder"}}
}

func TestStewardRemoval_OfflineStewardAcceptedAndShown(t *testing.T) {
	n := newRemovalX509Node(t)
	view := n.request(removalSteward)
	assert.Equal(t, "pending", view.State)
	assert.Equal(t, testSignerAccountID, view.RequestedBy)
	assert.Empty(t, n.publisher.params, "nothing is sent to a steward that is not connected")

	detail := n.steward(removalSteward)
	require.NotNil(t, detail.Removal)
	assert.Equal(t, view.ID, detail.Removal.ID)

	rec := n.do(http.MethodGet, "/stewards", actionPrincipal(testSignerAccountID), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var list struct {
		Data []StewardInfo `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Len(t, list.Data, 1)
	require.NotNil(t, list.Data[0].Removal)
	assert.Equal(t, "pending", list.Data[0].Removal.State)

	requested := n.auditEntries("steward.removal_requested")
	require.Len(t, requested, 1)
	assert.Equal(t, testSignerAccountID, requested[0].UserID)
	assert.Equal(t, business.AuditUserTypeHuman, requested[0].UserType)
	assert.Equal(t, business.AuditSeverityHigh, requested[0].Severity)
	signed := n.auditEntries("steward_action.request")
	require.Len(t, signed, 1)
	assert.Equal(t, "restore service after incident", signed[0].Details["justification"])
}

func TestStewardRemoval_RefusedRequestsWriteNothing(t *testing.T) {
	restart := operatorpayload.Action{Verb: "service.restart", TargetKind: "service", TargetName: "spooler"}
	other := stewardRemovalAction("steward-other")
	cases := []struct {
		name   string
		opts   actionOpts
		change func(map[string]interface{})
		status int
		code   string
	}{
		{"no proof", actionOpts{}, func(b map[string]interface{}) { delete(b, "signature") }, http.StatusForbidden, "OPERATOR_SIGNATURE_REQUIRED"},
		{"another verb signed", actionOpts{signAs: &restart}, nil, http.StatusForbidden, "INVALID_SIGNATURE"},
		{"another target signed", actionOpts{signAs: &other}, nil, http.StatusForbidden, "INVALID_SIGNATURE"},
		{"targets of another steward", actionOpts{targets: []string{"steward-other"}}, nil, http.StatusBadRequest, "INVALID_TARGETS"},
		{"no justification", actionOpts{}, func(b map[string]interface{}) { b["justification"] = " " }, http.StatusBadRequest, "MISSING_JUSTIFICATION"},
		{"no nonce", actionOpts{}, func(b map[string]interface{}) { b["nonce"] = "" }, http.StatusBadRequest, "MISSING_NONCE"},
		{"expired", actionOpts{expiresIn: -time.Minute}, nil, http.StatusBadRequest, "ENVELOPE_EXPIRED"},
		{"too long lived", actionOpts{expiresIn: time.Hour}, nil, http.StatusBadRequest, "ENVELOPE_TTL_EXCEEDED"},
		{"an action word", actionOpts{}, func(b map[string]interface{}) { b["action"] = "remove" }, http.StatusBadRequest, "INVALID_REQUEST"},
	}
	n := newRemovalX509Node(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := n.removalBody(removalSteward, tc.opts)
			if tc.change != nil {
				tc.change(body)
			}
			rec := n.postRemoval(actionPrincipal(testSignerAccountID), removalSteward, body)
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			assert.Equal(t, tc.code, errorCode(t, rec))
			assert.Nil(t, n.record(removalSteward).Removal)
		})
	}
	denied := n.auditEntries("steward_action.request")
	require.Len(t, denied, 2, "each invalid signature is audited")
	assert.Equal(t, business.AuditResultDenied, denied[0].Result)
}

func TestStewardRemoval_ScopeAndAccess(t *testing.T) {
	n := newRemovalX509Node(t)

	foreign := actionPrincipal("op-b")
	foreign.TenantID = "msp-b"
	rec := n.postRemoval(foreign, removalSteward, n.removalBody(removalSteward, actionOpts{account: "op-b"}))
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

	rec = n.postRemoval(actionPrincipal(testSignerAccountID), "steward-unknown", n.removalBody("steward-unknown", actionOpts{}))
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

	weak := actionPrincipal(testSignerAccountID)
	weak.Assurance = session.AssuranceBasic
	rec = n.postRemoval(weak, removalSteward, n.removalBody(removalSteward, actionOpts{}))
	assert.NotEqual(t, http.StatusAccepted, rec.Code)
	assert.Nil(t, n.record(removalSteward).Removal)

	require.NoError(t, n.store.DeregisterSteward(context.Background(), removalSteward))
	rec = n.postRemoval(actionPrincipal(testSignerAccountID), removalSteward, n.removalBody(removalSteward, actionOpts{}))
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "STEWARD_RETIRED", errorCode(t, rec))
}

func TestStewardRemoval_RootWithoutCrossingGetsChallenge(t *testing.T) {
	server := setupTestServer(t)
	server.certManager = newTLSTestCertManager(t)
	wireCrossingStore(t, server)
	seedRootTenant(t, server)
	createTestTenant(t, server, saTenant, "root")
	n := newRemovalNode(t, server)

	rec := n.postRemoval(rootScopedPrincipal("root-op"), removalSteward, n.removalBody(removalSteward, actionOpts{}))
	assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)
	assert.Nil(t, n.record(removalSteward).Removal)
}

func TestStewardRemoval_Unwired503(t *testing.T) {
	n := newRemovalX509Node(t)
	n.server.SetAgentRemovals(nil)
	rec := n.postRemoval(actionPrincipal(testSignerAccountID), removalSteward, n.removalBody(removalSteward, actionOpts{}))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, http.StatusServiceUnavailable, n.report(n.stewardCert(removalSteward), finishedReport("abc")).Code)
}

func TestStewardRemoval_PrepareAndServiceRouteRefusesTheVerb(t *testing.T) {
	n := newRemovalX509Node(t)
	p := actionPrincipal(testSignerAccountID)
	prepare := func(body map[string]string) *httptest.ResponseRecorder {
		return n.do(http.MethodPost, "/stewards/"+removalSteward+"/actions/prepare", p, body)
	}

	rec := prepare(map[string]string{"target_kind": "steward", "target_name": removalSteward, "action": "remove"})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data stewardActionPrepareResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	want, err := operatorpayload.ActionContent(stewardRemovalAction(removalSteward))
	require.NoError(t, err)
	assert.Equal(t, base64.StdEncoding.EncodeToString(want), resp.Data.Content)
	assert.Equal(t, operatorpayload.ActionShell, resp.Data.Shell)

	for name, body := range map[string]map[string]string{
		"another target": {"target_kind": "steward", "target_name": "steward-other", "action": "remove"},
		"another action": {"target_kind": "steward", "target_name": removalSteward, "action": "restart"},
		"an image":       {"target_kind": "steward", "target_name": removalSteward, "action": "remove", "image": "x"},
	} {
		assert.Equal(t, http.StatusBadRequest, prepare(body).Code, name)
	}

	require.NoError(t, n.server.controllerService.RegisterSteward(saSteward, saTenant, "addr", "active"))
	n.server.SetRunManager(newTestRunManager(t), newTestRunQueue(t))
	for _, path := range []string{"/services/spooler/actions", "/processes/1/actions"} {
		body := n.removalBody(saSteward, actionOpts{})
		body["action"] = "remove"
		rec := n.do(http.MethodPost, "/stewards/"+saSteward+path, p, body)
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Equal(t, "INVALID_ACTION", errorCode(t, rec))
	}
}

func TestStewardRemovalReport_Certificates(t *testing.T) {
	n := newRemovalX509Node(t)
	id := n.request(removalSteward).ID

	assert.Equal(t, http.StatusUnauthorized, n.report(nil, finishedReport(id)).Code)

	// Another steward's certificate reaches that steward's record only.
	n.addSteward("steward-removal-2", saTenant, business.StewardStatusActive)
	rec := n.report(n.stewardCert("steward-removal-2"), finishedReport(id))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, http.StatusForbidden, n.report(n.stewardCert("steward-nobody"), finishedReport(id)).Code)

	revoked := n.stewardCert(removalSteward)
	require.NoError(t, n.server.certManager.Revoke(revoked.SerialNumber))
	assert.Equal(t, http.StatusForbidden, n.report(revoked, finishedReport(id)).Code)

	good := n.stewardCert(removalSteward)
	assert.Equal(t, http.StatusBadRequest, n.report(good, map[string]string{"execution_id": id, "steward_id": "x"}).Code)
	assert.Equal(t, http.StatusConflict, n.report(good, finishedReport("not-the-removal")).Code)
	assert.Equal(t, business.StewardStatusLost, n.record(removalSteward).Status)
	assert.Equal(t, "pending", string(n.record(removalSteward).Removal.State))
}

func TestStewardRemovalReport_FailedKeepsTheStewardRegistered(t *testing.T) {
	n := newRemovalX509Node(t)
	require.NoError(t, n.store.UpdateStewardStatus(context.Background(), removalSteward, business.StewardStatusTampered))
	id := n.request(removalSteward).ID

	rec := n.report(n.stewardCert(removalSteward), stewardremoval.Report{
		ExecutionID: id, Outcome: stewardremoval.OutcomeFailed, Reason: "the service did not stop",
	})

	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	assert.Equal(t, business.StewardStatusTampered, n.record(removalSteward).Status)
	detail := n.steward(removalSteward)
	require.NotNil(t, detail.Removal)
	assert.Equal(t, "failed", detail.Removal.State)
	failed := n.auditEntries("steward.removal_failed")
	require.Len(t, failed, 1)
	assert.Equal(t, removalSteward, failed[0].UserID)
	assert.Equal(t, business.AuditResultFailure, failed[0].Result)
	assert.Equal(t, "the service did not stop", failed[0].Details["reason"])
}

func TestStewardRemovalReport_FinishedRetiresTheSteward(t *testing.T) {
	n := newRemovalX509Node(t)
	id := n.request(removalSteward).ID
	device := "device-" + removalSteward
	addDeviceRefresh(t, n.pending, "waiting", device, saTenant, business.PendingRefreshStatusPending)
	certificate := n.stewardCert(removalSteward)

	n.store.fail = true
	rec := n.report(certificate, finishedReport(id))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "store unavailable")
	assert.Equal(t, business.StewardStatusLost, n.record(removalSteward).Status)

	n.store.fail = false
	require.Equal(t, http.StatusNoContent, n.report(certificate, finishedReport(id)).Code)

	assert.Equal(t, business.StewardStatusDeregistered, n.record(removalSteward).Status)
	requireRefreshStatus(t, n.pending, "waiting", business.PendingRefreshStatusExpired)
	decommissioned := n.auditEntries("steward.decommissioned")
	require.Len(t, decommissioned, 1)
	assert.Equal(t, testSignerAccountID, decommissioned[0].UserID)
	finished := n.auditEntries("steward.removal_finished")
	require.Len(t, finished, 1)
	assert.Equal(t, removalSteward, finished[0].UserID)

	refresh := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/"+device+"/refresh/challenge", nil)
	refreshed := httptest.NewRecorder()
	n.server.handleRefreshChallenge(refreshed, mux.SetURLVars(refresh, map[string]string{"device_id": device}))
	assert.Equal(t, http.StatusForbidden, refreshed.Code, refreshed.Body.String())

	detail := n.steward(removalSteward)
	require.NotNil(t, detail.Removal)
	assert.Equal(t, "finished", detail.Removal.State)
	assert.Equal(t, []string{"a log folder"}, detail.Removal.Left)

	before := n.record(removalSteward).Removal
	again := n.report(certificate, finishedReport(id))
	assert.Equal(t, http.StatusForbidden, again.Code, again.Body.String())
	assert.Equal(t, before, n.record(removalSteward).Removal)
}

func TestStewardRemoval_DecommissionWithdrawsAnUnsentRemoval(t *testing.T) {
	n := newRemovalX509Node(t)
	n.request(removalSteward)

	require.Equal(t, http.StatusOK, deleteDecommissionSteward(n.server, removalSteward).Code)

	detail := n.steward(removalSteward)
	require.NotNil(t, detail.Removal)
	assert.Equal(t, "cancelled", detail.Removal.State)
	assert.Len(t, n.auditEntries("steward.removal_cancelled"), 1)
}

func TestHandleRequestStewardRemoval_NoActor_Returns401(t *testing.T) {
	n := newRemovalX509Node(t)
	body := n.removalBody(removalSteward, actionOpts{})
	for _, tc := range noActorCases(saTenant) {
		t.Run(tc.name, func(t *testing.T) {
			rec := callAs(n.server.handleRequestStewardRemoval, tc.principal, http.MethodPost, "/",
				map[string]string{"id": removalSteward}, body)
			assertAuthenticationRequired(t, rec)
			assert.Nil(t, n.record(removalSteward).Removal)
			assert.Empty(t, n.auditEntries("steward.removal_requested"))
		})
	}
}

// webAuthnRemovalRequest signs the removal of an offline, locked steward in the
// browser. It returns the node, the person and the request body. Without a signing
// certificate no credential manifest can be built.
func webAuthnRemovalRequest(t *testing.T, withSigningCertificate bool) (*removalNode, *Principal, map[string]interface{}) {
	t.Helper()
	return webAuthnSignedRemoval(t, withSigningCertificate, stewardRemovalAction(removalSteward), removalSteward)
}

// webAuthnSignedRemoval signs action for targets in the browser with one tap: sign/begin
// and sign/finish. The first steward is locked, every other one is offline.
func webAuthnSignedRemoval(t *testing.T, withSigningCertificate bool, action operatorpayload.Action, targets ...string) (*removalNode, *Principal, map[string]interface{}) {
	t.Helper()
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	credID := []byte("removal-cred")
	priv, pub := generateSyntheticCredential(t)
	injectSignCredential(t, server, username, credID, pub, 0)
	setAccountGrant(t, server, username, true)
	server.certManager = newTLSTestCertManager(t)
	if withSigningCertificate {
		ensureSharedSigningCertificate(t, server.certManager)
	}
	acct, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	acct.RootScope = true // the manifest roster is narrowed to operators whose scope covers the steward
	require.NoError(t, server.persistAccount(context.Background(), acct, "test"))
	server.cacheAccount(acct)
	seedScopeTenants(t, server)
	n := newRemovalNode(t, server)
	ctx := context.Background()
	require.NoError(t, n.store.UpdateStewardStatus(ctx, removalSteward, business.StewardStatusTampered))
	for _, id := range targets[1:] {
		n.addSteward(id, saTenant, business.StewardStatusLost)
	}

	p := &Principal{ID: acct.ID, Name: username, TenantID: saTenant, Assurance: session.AssuranceStrong,
		ImplicitAdmin: true, AccountBound: true}
	content, err := operatorpayload.ActionContent(action)
	require.NoError(t, err)
	begin, err := json.Marshal(OperatorPayloadSignBeginRequest{
		Selector: "id:" + strings.Join(targets, ","), Content: content, Shell: operatorpayload.ActionShell,
	})
	require.NoError(t, err)
	rec := doSignBegin(t, server, p, "sess", bytes.NewReader(begin))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var begun OperatorPayloadSignBeginResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &struct {
		Data *OperatorPayloadSignBeginResponse `json:"data"`
	}{&begun}))
	assert.ElementsMatch(t, targets, begun.Envelope.Targets)

	assertion := webauthntest.Assert(t, priv, credID, tvRPID, tvOrigin,
		base64.RawURLEncoding.EncodeToString(begun.Assertion.Response.Challenge))
	rec = doSignFinish(t, server, p, "sess", assertion.Reader())
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var signed OperatorPayloadSignFinishResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &struct {
		Data *OperatorPayloadSignFinishResponse `json:"data"`
	}{&signed}))

	return n, p, map[string]interface{}{
		"justification": "the device leaves the fleet", "nonce": signed.Envelope.Nonce,
		"expires_at": signed.Envelope.ExpiresAt.Format(time.RFC3339Nano), "targets": signed.Envelope.Targets,
		"webauthn": OperatorWebAuthnProof{AuthenticatorData: signed.AuthenticatorData,
			ClientDataJSON: signed.ClientDataJSON, Signature: signed.Signature, CredentialID: signed.CredentialID},
	}
}

// A person signs the removal of an offline, locked steward in the browser, then
// requests it. The command parameters carry the keys of a steward action and the
// manifest.
func TestStewardRemoval_WebAuthnSignedForALockedSteward(t *testing.T) {
	n, p, body := webAuthnRemovalRequest(t, true)
	ctx := context.Background()

	// The steward declares the feature but holds no connection here, so the command
	// is published and not delivered: the removal waits for a new signature.
	require.NoError(t, n.store.ResetCapabilities(ctx, removalSteward, "conn-0"))
	applied, err := n.store.DeclareCapabilities(ctx, removalSteward, "conn-0", business.StewardCapabilityRecord{
		State: business.StewardCapabilityDeclared, Features: []string{cpTypes.FeatureRemoteRemoval},
	})
	require.NoError(t, err)
	require.True(t, applied)
	rec := n.postRemoval(p, removalSteward, body)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())

	require.Len(t, n.publisher.params, 1)
	params := n.publisher.params[0]
	for _, key := range []string{"nonce", "expires_at", "webauthn_authenticator_data", "webauthn_client_data_json",
		"webauthn_signature", "webauthn_credential_id", "webauthn_manifest"} {
		assert.IsType(t, "", params[key], key)
		assert.NotEmpty(t, params[key], key)
	}
	assert.Equal(t, []string{removalSteward}, params["targets"])
	assert.NotContains(t, params, "signature_value")
}
