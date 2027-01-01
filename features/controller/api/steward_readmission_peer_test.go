// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// Issue #7449: a status that one controller node ends (a re-admission, a tamper restore,
// the claim of an approved registration) is over on every node, also on one whose
// registry entry still holds it.

const (
	readmitSteward = "steward-readmitted"
	readmitTenant  = "msp-a"
)

// readmissionNode is one controller node of the cluster: a full API server over its real
// fleet query, with an operator who can sign a command with a passkey.
type readmissionNode struct {
	*webAuthnActionFixture
	name     string
	operator *Principal
	readKey  string
	sent     int // commands posted; each has a text of its own, or the queue drops it as a duplicate
}

// readmissionCluster is two nodes with one steward store, one pending refresh store, one
// nonce store, one DNA storage (with it one device-tenant mapping) and one certificate
// manager. Each has its own registry of stewards.
type readmissionCluster struct {
	a, b  *readmissionNode
	store business.StewardStore
}

func newReadmissionCluster(t *testing.T) *readmissionCluster {
	t.Helper()
	certMgr := newTLSTestCertManager(t)
	ensureSharedSigningCertificate(t, certMgr)
	shared := pkgtesting.SetupTestStorage(t)
	c := &readmissionCluster{store: newTestSQLiteStewardStore(t)}

	var dna *fleetStorage.Manager
	newNode := func(name string) *readmissionNode {
		f := newWebAuthnActionFixture(t)
		s := f.server
		s.cfg.Transport.ExternalAddress = "localhost" // named in the answer to a claim
		if dna == nil {
			dna = wireFleetStorageBackedService(t, s)
		} else {
			s.controllerService = service.NewControllerServiceWithStorage(logging.NewNoopLogger(), dna)
		}
		seedTenantTree(t, s)
		s.certManager = certMgr
		s.SetStewardStore(c.store)
		s.controllerService.SetStewardStore(c.store)
		s.SetPendingRefreshStore(shared.GetPendingRefreshStore())
		s.SetRefreshPolicyStore(shared.GetRefreshPolicyStore())
		s.SetNonceStore(shared.GetNonceStore())
		s.SetRunManager(newTestRunManager(t), newTestRunQueue(t))
		useServerFleetQuery(s)

		acct, err := s.getAccount(context.Background(), f.username)
		require.NoError(t, err)
		acct.RootScope = true
		require.NoError(t, s.persistAccount(context.Background(), acct, "test"))
		s.cacheAccount(acct)
		return &readmissionNode{
			webAuthnActionFixture: f,
			name:                  name,
			operator:              &Principal{ID: acct.ID, Name: f.username, Assurance: session.AssuranceStrong, GlobalScope: true},
			readKey:               NewEphemeralTestKey(t, s, []string{"steward:read", "steward:list"}, readmitTenant, 5*time.Minute),
		}
	}
	c.a, c.b = newNode("node A"), newNode("node B")
	return c
}

func (c *readmissionCluster) nodes() []*readmissionNode { return []*readmissionNode{c.a, c.b} }

func (c *readmissionCluster) recordStatus(t *testing.T) business.StewardStatus {
	t.Helper()
	rec, err := c.store.GetSteward(context.Background(), readmitSteward)
	require.NoError(t, err)
	return rec.Status
}

// entryStatus is the status in the node's own registry entry.
func (n *readmissionNode) entryStatus(t *testing.T) string {
	t.Helper()
	info, ok := n.server.controllerService.GetStewardInfo(readmitSteward)
	require.True(t, ok, "%s has an entry for the steward", n.name)
	return info.Status
}

// connect is an authenticated connect of the steward to this node, as the control plane's
// connect hook reports it.
func (n *readmissionNode) connect() {
	n.server.controllerService.EnsureSteward(readmitSteward, "", "active")
}

// requireShows checks the steward's status in the node's steward list and detail.
func (n *readmissionNode) requireShows(t *testing.T, want string) {
	t.Helper()
	code, detail := getStewardJSON(t, n.server, n.readKey, readmitSteward)
	require.Equal(t, http.StatusOK, code, n.name)
	assert.Equal(t, want, detail.Status, "%s: detail", n.name)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards?include_quarantined=true&include_deregistered=true", nil)
	req.Header.Set("X-API-Key", n.readKey)
	rec := serveRequest(n.server, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var list struct {
		Data []StewardInfo `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Len(t, list.Data, 1, n.name)
	assert.Equal(t, want, list.Data[0].Status, "%s: list", n.name)
}

// postSignedCommand sends the steward a command with a real passkey signature through
// this node.
func (n *readmissionNode) postSignedCommand(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	n.sent++
	env := runCmdEnvelope([]string{readmitSteward})
	env.Content = fmt.Appendf(nil, "echo %d", n.sent)
	body := webAuthnRunBody(t, n.webAuthnActionFixture, env)
	body["target"] = "id:" + readmitSteward
	return postRunWithPrincipal(t, n.server.handlePostRunCommand, "/api/v1/runs/command", n.operator, body)
}

// requireAcceptsCommand checks that this node queues a signed command for the steward.
func (n *readmissionNode) requireAcceptsCommand(t *testing.T) {
	t.Helper()
	before := len(n.server.runExecutionQueue.PeekForDevice(readmitSteward))
	rec := n.postSignedCommand(t)
	require.Equal(t, http.StatusOK, rec.Code, "%s: %s", n.name, rec.Body.String())
	queued := n.server.runExecutionQueue.PeekForDevice(readmitSteward)
	require.Len(t, queued, before+1, n.name)
	assert.NotEmpty(t, queued[before].Metadata["webauthn_manifest"], n.name)
}

// requireRefusesCommand checks that this node refuses the command for want of a manifest.
func (n *readmissionNode) requireRefusesCommand(t *testing.T) {
	t.Helper()
	rec := n.postSignedCommand(t)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, "%s: %s", n.name, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "MANIFEST_UNAVAILABLE", n.name)
	assert.Empty(t, n.server.runExecutionQueue.PeekForDevice(readmitSteward), n.name)
}

// enrol registers the steward through node n and connects it there.
func (c *readmissionCluster) enrol(t *testing.T, n *readmissionNode) ed25519.PrivateKey {
	t.Helper()
	pub, priv := newTestEd25519KeyPair(t)
	seedSteward(t, c.store, &business.StewardRecord{
		ID: readmitSteward, TenantID: readmitTenant, DeviceID: testDeviceID,
		Status: business.StewardStatusRegistered, IdentityKeyPub: []byte(pub),
	})
	require.NoError(t, n.server.controllerService.RegisterSteward(readmitSteward, readmitTenant, "", "registered"))
	_, err := n.server.certManager.GenerateClientCertificate(&cert.ClientCertConfig{CommonName: readmitSteward, ValidityDays: 1})
	require.NoError(t, err)
	n.connect()
	require.Equal(t, business.StewardStatusActive, c.recordStatus(t))
	return priv
}

// rotateThrough rotates the steward's credentials through node n, which archives it.
func (c *readmissionCluster) rotateThrough(t *testing.T, n *readmissionNode) {
	t.Helper()
	rec := callClone(n.server.handleRotateCredentials, http.MethodPost, "/", map[string]string{"id": readmitSteward}, readmitTenant, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, business.StewardStatusArchived, c.recordStatus(t))
}

// readmitThrough queues the steward's refresh, approves it and lets the steward claim it,
// all through node n.
func (c *readmissionCluster) readmitThrough(t *testing.T, n *readmissionNode, priv ed25519.PrivateKey) {
	t.Helper()
	challenge := issueChallenge(t, n.server, testDeviceID, readmitTenant)
	queued := postComplete(n.server, testDeviceID, buildValidCompleteRequest(t, testDeviceID, readmitTenant, challenge, priv, nil))
	require.Equal(t, http.StatusAccepted, queued.Code, queued.Body.String())
	var q RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(queued.Body.Bytes(), &q))

	approve := callClone(n.server.handleApproveRefresh, http.MethodPost, "/", map[string]string{"pending_id": q.PendingID}, readmitTenant, nil)
	require.Equal(t, http.StatusOK, approve.Code, approve.Body.String())

	claimed := postClaim(t, n.server, testDeviceID, readmitTenant, q.PendingID, priv)
	require.Equal(t, http.StatusOK, claimed.Code, claimed.Body.String())
	require.Equal(t, business.StewardStatusRegistered, c.recordStatus(t))
}

// TestReadmissionThroughPeerNode: node A rotates the steward's credentials, node B serves
// the approval and the refresh, and then the steward connects to A again.
func TestReadmissionThroughPeerNode(t *testing.T) {
	c := newReadmissionCluster(t)
	priv := c.enrol(t, c.a)
	c.b.connect() // node B served the steward for a while: it has an entry too
	c.a.connect()

	c.rotateThrough(t, c.a)
	require.Equal(t, "active", c.b.entryStatus(t), "precondition: node B saw nothing of the rotation")
	for _, n := range c.nodes() {
		n.requireShows(t, "archived")
		n.requireRefusesCommand(t)
	}

	c.readmitThrough(t, c.b, priv)
	require.Equal(t, "archived", c.a.entryStatus(t), "precondition: node A saw nothing of the re-admission")
	c.a.requireShows(t, "registered")

	c.b.connect()
	require.Equal(t, business.StewardStatusActive, c.recordStatus(t))
	require.Equal(t, "archived", c.a.entryStatus(t), "precondition: node A saw nothing of the connect")
	for _, n := range c.nodes() {
		n.requireShows(t, "active")
		n.requireAcceptsCommand(t)
	}

	c.a.connect()
	assert.Equal(t, "active", c.a.entryStatus(t), "a connect replaces the old entry status")
	for _, n := range c.nodes() {
		n.requireShows(t, "active")
		n.requireAcceptsCommand(t)
	}
}

// TestReadmissionThroughPeerNode_FirstConnectToTheOldNode: the re-admitted steward
// connects first to the node that holds the old entry, so this connect alone moves the
// record from registered to active.
func TestReadmissionThroughPeerNode_FirstConnectToTheOldNode(t *testing.T) {
	c := newReadmissionCluster(t)
	priv := c.enrol(t, c.a)
	c.rotateThrough(t, c.a)
	c.readmitThrough(t, c.b, priv)
	require.Equal(t, "archived", c.a.entryStatus(t), "precondition: node A saw nothing of the re-admission")

	c.a.connect()

	assert.Equal(t, business.StewardStatusActive, c.recordStatus(t))
	c.a.requireShows(t, "active")
	c.a.requireAcceptsCommand(t)
}

// TestReadmissionThroughPeerNode_PeerServesBoth: node B serves the rotation and the
// re-admission, so the entry of node A is active all the time, and then the steward
// connects to A.
func TestReadmissionThroughPeerNode_PeerServesBoth(t *testing.T) {
	c := newReadmissionCluster(t)
	priv := c.enrol(t, c.a)
	c.b.connect()

	c.rotateThrough(t, c.b)
	c.readmitThrough(t, c.b, priv)
	require.Equal(t, "active", c.a.entryStatus(t), "precondition: node A saw nothing of the rotation")
	for _, n := range c.nodes() {
		n.requireShows(t, "registered")
		n.requireAcceptsCommand(t)
	}

	c.a.connect()

	assert.Equal(t, business.StewardStatusActive, c.recordStatus(t))
	for _, n := range c.nodes() {
		n.requireShows(t, "active")
		n.requireAcceptsCommand(t)
	}
}

// TestReadmissionThroughPeerNode_NodeStartedWhileArchived: a node that starts while the
// record is archived loads that status, and the refresh is then served by the other node.
func TestReadmissionThroughPeerNode_NodeStartedWhileArchived(t *testing.T) {
	c := newReadmissionCluster(t)
	priv := c.enrol(t, c.b)
	c.rotateThrough(t, c.b)

	require.NoError(t, c.a.server.controllerService.LoadFromStorage(context.Background()))
	require.Equal(t, "archived", c.a.entryStatus(t), "precondition: node A loaded the archived status")

	c.readmitThrough(t, c.b, priv)
	c.b.connect()

	c.a.requireShows(t, "active")
	c.a.requireAcceptsCommand(t)
}

// TestTamperRestoreThroughPeerNode: a steward that node A holds as tampered is restored
// through node B.
func TestTamperRestoreThroughPeerNode(t *testing.T) {
	c := newReadmissionCluster(t)
	c.enrol(t, c.a)
	c.a.server.HandleStewardTamperAlarm(context.Background(), readmitSteward, tamperReasons)
	require.Equal(t, business.StewardStatusTampered, c.recordStatus(t))
	require.Equal(t, "tampered", c.a.entryStatus(t))

	rec := callClone(c.b.server.handleRestoreTamperedSteward, http.MethodPost, "/",
		map[string]string{"id": readmitSteward}, readmitTenant, map[string]string{"reason": "checked"})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	require.Equal(t, "tampered", c.a.entryStatus(t), "precondition: node A saw nothing of the restore")
	c.a.requireShows(t, "active")
	c.a.requireAcceptsCommand(t)
}

// TestRegistrationClaimThroughPeerNode: node A holds a registration as quarantined, and
// the steward claims it through node B once it is approved.
func TestRegistrationClaimThroughPeerNode(t *testing.T) {
	c := newReadmissionCluster(t)
	const regToken, pendingID = "cfgms_reg_claim_peer_node", "pending-claim-peer-node"
	ctx := context.Background()
	tokens := newTestRegistrationStore(t)
	require.NoError(t, tokens.SaveToken(ctx, &registration.Token{
		Token: regToken, TenantID: readmitTenant, ControllerURL: "grpc://controller:7443",
	}))
	pending := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	c.b.server.registrationTokenStore = tokens
	c.b.server.SetPendingStore(pending)

	require.NoError(t, c.a.server.controllerService.RegisterSteward(readmitSteward, readmitTenant, "", "quarantined"))
	now := time.Now().UTC()
	require.NoError(t, pending.AddPending(ctx, &business.PendingRegistrationEntry{
		PendingID: pendingID, StewardID: readmitSteward, TenantID: readmitTenant, TokenStr: regToken,
		SourceIP: "10.0.0.1", RegisteredAt: now, ExpiresAt: now.Add(time.Hour),
		Status: business.PendingRegistrationStatusApproved, CSRPEM: testValidCSRPEM,
	}))
	c.a.requireShows(t, "quarantined")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+regToken)
	rec := httptest.NewRecorder()
	c.b.server.handleRegistrationStatus(rec, withVars(req, map[string]string{"pending_id": pendingID}))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, business.StewardStatusRegistered, c.recordStatus(t))

	require.Equal(t, "quarantined", c.a.entryStatus(t), "precondition: node A saw nothing of the claim")
	c.a.requireShows(t, "registered")

	c.a.connect()
	assert.Equal(t, business.StewardStatusActive, c.recordStatus(t))
	c.a.requireShows(t, "active")
	c.a.requireAcceptsCommand(t)
}

// TestStewardManifestAccess_FollowsTheRecordOnEveryNode: the operator credential manifest
// and the steward-certificate routes decide on the durable record, whatever status the
// registry entry of the node holds.
func TestStewardManifestAccess_FollowsTheRecordOnEveryNode(t *testing.T) {
	cases := []struct {
		record  business.StewardStatus
		accepts bool
	}{
		{business.StewardStatusArchived, false},
		{business.StewardStatusDormant, false},
		{business.StewardStatusRevoked, false},
		{business.StewardStatusDeregistered, false},
		{business.StewardStatusActive, true},
	}
	c := newReadmissionCluster(t)
	for _, tc := range cases {
		t.Run(string(tc.record), func(t *testing.T) {
			for entry, n := range map[string]*readmissionNode{"active": c.a, "archived": c.b} {
				id := "steward-" + string(tc.record) + "-entry-" + entry
				seedSteward(t, c.store, &business.StewardRecord{ID: id, TenantID: readmitTenant, Status: tc.record})
				require.NoError(t, n.server.controllerService.RegisterSteward(id, readmitTenant, "", entry))

				manifest, err := n.server.buildWebAuthnManifestForSteward(context.Background(), id)
				rec, _ := getStewardRevocationManifest(t, n.server, n.server.certManager, id)
				if tc.accepts {
					assert.NoError(t, err, "entry %s", entry)
					assert.NotEmpty(t, manifest, "entry %s", entry)
					assert.Equal(t, http.StatusOK, rec.Code, "entry %s: %s", entry, rec.Body.String())
					continue
				}
				assert.ErrorContains(t, err, "terminal status", "entry %s", entry)
				assert.Equal(t, http.StatusForbidden, rec.Code, "entry %s: %s", entry, rec.Body.String())
			}
		})
	}
}
