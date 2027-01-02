// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const secondRemovalSteward = "steward-removal-2"

// listBody is a removal request for the stewards of targets, signed once with an
// operator certificate.
func (n *removalNode) listBody(o actionOpts, targets ...string) map[string]interface{} {
	n.t.Helper()
	if o.targets == nil {
		o.targets = targets
	}
	return n.signAction(stewardRemovalListAction(), map[string]interface{}{}, o).body
}

func (n *removalNode) postList(p *Principal, body interface{}) *httptest.ResponseRecorder {
	n.t.Helper()
	return n.do(http.MethodPost, "/stewards/removals", p, body)
}

func listResults(t *testing.T, rec *httptest.ResponseRecorder) []StewardRemovalResult {
	t.Helper()
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	var resp struct {
		Data StewardRemovalListResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data.Results
}

// One signature asks for the removal of every steward it names. The answer has a line
// for each one, in the order of the list: a locked steward waits for a signature of its
// own, and an unknown, a foreign and a retired one are refused alone.
func TestStewardRemovalList_OneSignatureManyStewards(t *testing.T) {
	n := newRemovalX509Node(t)
	n.addSteward("steward-locked", "client-1", business.StewardStatusTampered)
	n.addSteward("steward-retired", saTenant, business.StewardStatusDeregistered)
	n.addSteward("steward-foreign", "msp-b", business.StewardStatusLost)
	targets := []string{removalSteward, "steward-unknown", "steward-locked", "steward-foreign", "steward-retired"}
	body := n.listBody(actionOpts{}, targets...)

	results := listResults(t, n.postList(actionPrincipal(testSignerAccountID), body))
	require.Len(t, results, len(targets))
	for i, id := range targets {
		assert.Equal(t, id, results[i].StewardID)
	}
	require.NotNil(t, results[0].Removal)
	assert.Equal(t, "pending", results[0].Removal.State)
	require.NotNil(t, results[2].Removal)
	assert.Equal(t, "waiting_signature", results[2].Removal.State)
	for i, code := range map[int]string{1: "STEWARD_NOT_FOUND", 3: "STEWARD_NOT_FOUND", 4: "STEWARD_RETIRED"} {
		require.NotNil(t, results[i].Error, targets[i])
		assert.Equal(t, code, results[i].Error.Code, targets[i])
		assert.Nil(t, results[i].Removal, targets[i])
	}
	assert.Nil(t, n.record("steward-foreign").Removal)
	assert.Nil(t, n.record("steward-retired").Removal)

	audited := map[string]business.AuditResult{}
	for _, e := range n.auditEntries("steward_action.request") {
		assert.Equal(t, "stewards", e.Details["target_kind"])
		audited[e.ResourceID] = e.Result
	}
	assert.Equal(t, map[string]business.AuditResult{
		removalSteward: business.AuditResultSuccess, "steward-retired": business.AuditResultDenied,
	}, audited, "each steward of this tenant has its own entry")

	rec := n.postList(actionPrincipal(testSignerAccountID), body)
	assert.Equal(t, http.StatusConflict, rec.Code, "the signature works once: %s", rec.Body.String())
}

func TestStewardRemovalList_RefusedRequestsWriteNothing(t *testing.T) {
	single := stewardRemovalAction(removalSteward)
	pair := []string{removalSteward, secondRemovalSteward}
	cases := []struct {
		name   string
		opts   actionOpts
		change func(map[string]interface{})
		status int
		code   string
	}{
		{"no proof", actionOpts{}, func(b map[string]interface{}) { delete(b, "signature") }, http.StatusForbidden, "OPERATOR_SIGNATURE_REQUIRED"},
		{"the action of one steward signed", actionOpts{signAs: &single}, nil, http.StatusForbidden, "INVALID_SIGNATURE"},
		{"a steward added after signing", actionOpts{targets: pair[:1]}, func(b map[string]interface{}) { b["targets"] = pair }, http.StatusForbidden, "INVALID_SIGNATURE"},
		{"a steward taken out after signing", actionOpts{}, func(b map[string]interface{}) { b["targets"] = pair[:1] }, http.StatusForbidden, "INVALID_SIGNATURE"},
		{"no targets", actionOpts{}, func(b map[string]interface{}) { b["targets"] = []string{} }, http.StatusBadRequest, "INVALID_TARGETS"},
		{"a steward named twice", actionOpts{targets: []string{removalSteward, removalSteward}}, nil, http.StatusBadRequest, "INVALID_TARGETS"},
		{"an empty steward ID", actionOpts{}, func(b map[string]interface{}) { b["targets"] = []string{removalSteward, ""} }, http.StatusBadRequest, "INVALID_TARGETS"},
		{"a body over the limit", actionOpts{}, func(b map[string]interface{}) { b["nonce"] = strings.Repeat("n", stewardRemovalListMaxBodyBytes) }, http.StatusBadRequest, "INVALID_REQUEST"},
		{"only unknown stewards", actionOpts{targets: []string{"steward-unknown"}}, nil, http.StatusNotFound, "STEWARD_NOT_FOUND"},
		{"no justification", actionOpts{}, func(b map[string]interface{}) { b["justification"] = "" }, http.StatusBadRequest, "MISSING_JUSTIFICATION"},
		{"expired", actionOpts{expiresIn: -time.Minute}, nil, http.StatusBadRequest, "ENVELOPE_EXPIRED"},
		{"another field", actionOpts{}, func(b map[string]interface{}) { b["selector"] = "all" }, http.StatusBadRequest, "INVALID_REQUEST"},
	}
	n := newRemovalX509Node(t)
	n.addSteward(secondRemovalSteward, saTenant, business.StewardStatusLost)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := n.listBody(tc.opts, pair...)
			if tc.change != nil {
				tc.change(body)
			}
			rec := n.postList(actionPrincipal(testSignerAccountID), body)
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			assert.Equal(t, tc.code, errorCode(t, rec))
			for _, id := range pair {
				assert.Nil(t, n.record(id).Removal, id)
			}
		})
	}
	denied := n.auditEntries("steward_action.request")
	require.Len(t, denied, 3, "each invalid signature is audited once for the list")
	for _, e := range denied {
		assert.Equal(t, business.AuditResultDenied, e.Result)
		assert.Contains(t, e.Details["first_targets"], removalSteward)
		assert.Contains(t, []string{"1", "2"}, e.Details["target_count"])
	}
}

// declareRemoval makes the steward one that the controller may send the command to. It
// holds no connection, so the command is published and not delivered.
func (n *removalNode) declareRemoval(id string) {
	n.t.Helper()
	ctx := context.Background()
	require.NoError(n.t, n.store.ResetCapabilities(ctx, id, "conn-0"))
	applied, err := n.store.DeclareCapabilities(ctx, id, "conn-0", business.StewardCapabilityRecord{
		State: business.StewardCapabilityDeclared, Features: []string{cpTypes.FeatureRemoteRemoval},
	})
	require.NoError(n.t, err)
	require.True(n.t, applied)
}

// Nothing of the list's envelope is in a command, and a locked steward gets no command,
// also when both stewards could take one.
func TestStewardRemovalList_ProofStaysOnTheController(t *testing.T) {
	n := newRemovalX509Node(t)
	n.addSteward("steward-locked", saTenant, business.StewardStatusTampered)
	n.declareRemoval(removalSteward)
	n.declareRemoval("steward-locked")

	listResults(t, n.postList(actionPrincipal(testSignerAccountID), n.listBody(actionOpts{}, removalSteward, "steward-locked")))
	require.Len(t, n.publisher.params, 1, "only the steward that is not locked")
	params := n.publisher.params[0]
	assert.Equal(t, map[string]string{"kind": "steward", "name": removalSteward}, params["target"])
	for _, key := range []string{"targets", "nonce", "expires_at", "signature_algorithm", "signature_value", "signature_public_key"} {
		assert.NotContains(t, params, key)
	}
	assert.Equal(t, business.StewardRemovalSigning, n.record("steward-locked").Removal.State)
}

// The signature is used up once the first removal is written, so the caller's hang-up
// does not leave the rest of the list out.
func TestStewardRemovalList_WorkedThroughAfterAHangUp(t *testing.T) {
	n := newRemovalX509Node(t)
	targets := []string{removalSteward}
	for i := range 2 * stewardRemovalListWorkers {
		id := fmt.Sprintf("steward-many-%d", i)
		n.addSteward(id, saTenant, business.StewardStatusLost)
		targets = append(targets, id)
	}
	raw, err := json.Marshal(n.listBody(actionOpts{}, targets...))
	require.NoError(t, err)
	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	n.store.onWrite = hangUp
	req := withPrincipal(httptest.NewRequest(http.MethodPost, "/stewards/removals", bytes.NewReader(raw)).WithContext(ctx),
		actionPrincipal(testSignerAccountID))
	rec := httptest.NewRecorder()
	n.router.ServeHTTP(rec, req)

	require.Error(t, ctx.Err(), "the caller hung up")
	assert.Len(t, listResults(t, rec), len(targets))
	for _, id := range targets {
		assert.True(t, n.record(id).Removal.Open(), id)
	}
}

// The time for a list can end before its last steward. Each steward that the controller
// answers for still has its audit entry.
func TestStewardRemovalList_AuditedAfterTheTimeIsOver(t *testing.T) {
	n := newRemovalX509Node(t)
	var records []*business.StewardRecord
	var targets []string
	for i := range 3 * stewardRemovalListWorkers {
		id := fmt.Sprintf("steward-late-%d", i)
		n.addSteward(id, saTenant, business.StewardStatusLost)
		records, targets = append(records, n.record(id)), append(targets, id)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	list := stewardSignedTarget{tenantID: saTenant, stewardID: stewardRemovalListName, principalID: testSignerAccountID, action: stewardRemovalListAction()}
	results := n.server.requestRemovals(ctx, n.server.agentRemovalService(), records, list,
		signedStewardRequest{targets: targets, justification: "left the customer"}, "credential-1")
	require.Len(t, results, len(targets))

	var audited []string
	for _, e := range n.auditEntries("steward_action.request") {
		assert.Equal(t, testSignerAccountID, e.UserID)
		assert.Equal(t, "credential-1", e.Details["signer_id"])
		assert.Equal(t, "left the customer", e.Details["justification"])
		audited = append(audited, e.ResourceID)
	}
	assert.ElementsMatch(t, targets, audited)
}

// A panic in the work for one steward is that steward's error, and is audited.
func TestStewardRemovalList_PanicIsAudited(t *testing.T) {
	n := newRemovalX509Node(t)
	n.store.onWrite = func() { panic("store gone") }
	results := listResults(t, n.postList(actionPrincipal(testSignerAccountID), n.listBody(actionOpts{}, removalSteward)))
	require.NotNil(t, results[0].Error)
	assert.Equal(t, "INTERNAL_ERROR", results[0].Error.Code)

	entries := n.auditEntries("steward_action.request")
	require.Len(t, entries, 1)
	assert.Equal(t, removalSteward, entries[0].ResourceID)
	assert.Equal(t, business.AuditResultError, entries[0].Result)
	assert.Equal(t, testSignerAccountID, entries[0].UserID)
}

// A steward store that cannot be read refuses the list and leaves the signature unused.
// A write that fails for one steward is that steward's error alone.
func TestStewardRemovalList_StoreFailures(t *testing.T) {
	n := newRemovalX509Node(t)
	n.addSteward(secondRemovalSteward, saTenant, business.StewardStatusLost)
	p := actionPrincipal(testSignerAccountID)
	body := n.listBody(actionOpts{}, removalSteward, secondRemovalSteward)

	n.store.failRead = true
	rec := n.postList(p, body)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	n.store.failRead = false

	n.store.failsFor = removalSteward
	results := listResults(t, n.postList(p, body))
	require.NotNil(t, results[0].Error)
	assert.Equal(t, "INTERNAL_ERROR", results[0].Error.Code)
	require.NotNil(t, results[1].Removal)
	assert.Equal(t, "pending", results[1].Removal.State)
}

// The signature over a list is no signature for one of its stewards.
func TestStewardRemovalList_SignatureIsNotForTheOneStewardRoute(t *testing.T) {
	n := newRemovalX509Node(t)
	rec := n.postRemoval(actionPrincipal(testSignerAccountID), removalSteward, n.listBody(actionOpts{}, removalSteward))
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Nil(t, n.record(removalSteward).Removal)
}

func TestStewardRemovalList_RootWithoutCrossingGetsChallenge(t *testing.T) {
	server := setupTestServer(t)
	server.certManager = newTLSTestCertManager(t)
	wireCrossingStore(t, server)
	seedRootTenant(t, server)
	createTestTenant(t, server, saTenant, "root")
	n := newRemovalNode(t, server)
	n.addSteward("steward-of-root", "root", business.StewardStatusLost)

	rec := n.postList(rootScopedPrincipal("root-op"), n.listBody(actionOpts{}, "steward-of-root", removalSteward))
	assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)
	assert.Nil(t, n.record("steward-of-root").Removal, "nothing is written while a crossing is missing")
}

// Every steward of a list counts against the person's budget, and a list over the
// smallest bound of the tenants it touches is refused whole.
func TestStewardRemovalList_BoundAndBudget(t *testing.T) {
	n := newRemovalX509Node(t)
	n.addSteward(secondRemovalSteward, saTenant, business.StewardStatusLost)
	n.addSteward("steward-client", "client-1", business.StewardStatusLost)
	policies := newTestBlastRadiusPolicyStore()
	setBound := func(tenantID string, limit int) {
		t.Helper()
		require.NoError(t, policies.SetPolicy(context.Background(), &business.BlastRadiusPolicy{TenantID: tenantID, MaxTargets: &limit}))
	}
	setBound(saTenant, 3)
	setBound("client-1", 1)
	n.server.SetBlastRadiusPolicyStore(policies)
	n.server.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{
		saTenant: {saTenant}, "client-1": {saTenant, "client-1"},
	}))
	p := actionPrincipal(testSignerAccountID)

	rec := n.postList(p, n.listBody(actionOpts{}, removalSteward, "steward-client"))
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "BLAST_RADIUS_EXCEEDED", errorCode(t, rec))
	assert.Nil(t, n.record(removalSteward).Removal)

	listResults(t, n.postList(p, n.listBody(actionOpts{}, removalSteward, secondRemovalSteward, "steward-unknown")))
	rec = n.postList(p, n.listBody(actionOpts{}, removalSteward))
	require.Equal(t, http.StatusTooManyRequests, rec.Code, "3 stewards and 1 are over a bound of 3: %s", rec.Body.String())
	assert.Equal(t, "ACTION_BUDGET_EXCEEDED", errorCode(t, rec))
	denied := 0
	for _, e := range n.auditEntries("steward_action.request") {
		if e.Result == business.AuditResultDenied {
			denied++
			assert.NotEmpty(t, e.Details["target_count"])
		}
	}
	assert.Equal(t, 2, denied, "both refusals are audited")
}

func TestStewardRemovalList_Unwired503(t *testing.T) {
	n := newRemovalX509Node(t)
	n.server.SetAgentRemovals(nil)
	rec := n.postList(actionPrincipal(testSignerAccountID), n.listBody(actionOpts{}, removalSteward))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestStewardRemovalList_Prepare(t *testing.T) {
	n := newRemovalX509Node(t)
	rec := n.do(http.MethodPost, "/stewards/removals/prepare", actionPrincipal(testSignerAccountID), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data stewardActionPrepareResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	content, err := base64.StdEncoding.DecodeString(resp.Data.Content)
	require.NoError(t, err)
	assert.JSONEq(t, `{"v":1,"verb":"steward.remove","target_kind":"stewards","target_name":"listed","parameters":{}}`, string(content))
	assert.Equal(t, operatorpayload.ActionShell, resp.Data.Shell)
}

// One tap in the browser covers the list. The proof does not go to a device, so the
// request needs no credential manifest, also for the locked steward.
func TestStewardRemovalList_OneTapManyStewards(t *testing.T) {
	n, p, body := webAuthnSignedRemoval(t, false, stewardRemovalListAction(), removalSteward, secondRemovalSteward)
	states := map[string]string{}
	for _, r := range listResults(t, n.postList(p, body)) {
		require.NotNil(t, r.Removal, r.StewardID)
		states[r.StewardID] = r.Removal.State
	}
	assert.Equal(t, map[string]string{removalSteward: "waiting_signature", secondRemovalSteward: "pending"}, states)
	assert.Empty(t, n.publisher.params)
}
