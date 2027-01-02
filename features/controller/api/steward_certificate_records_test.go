// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

const (
	stewardCertTenant = "msp-a"
	stewardCertToken  = "cfgms_reg_steward_cert_cluster"
)

// stewardCertCluster is two controller nodes that share the CA, the revocation store, the secret
// store and the business stores. Each node has its own certificate directory and its
// own registry of connected stewards.
type stewardCertCluster struct {
	*signingCertCluster
	tokens registration.Store
}

func newStewardCertCluster(t *testing.T) *stewardCertCluster {
	t.Helper()
	c := &stewardCertCluster{signingCertCluster: newSigningCertCluster(t), tokens: newTestRegistrationStore(t)}
	require.NoError(t, c.tokens.SaveToken(context.Background(), &registration.Token{
		Token: stewardCertToken, TenantID: stewardCertTenant, ControllerURL: "grpc://controller:7443",
	}))
	c.wire(c.first)
	c.wire(c.second)
	return c
}

// wire gives a node what the handlers that issue and manage steward certificates need.
func (c *stewardCertCluster) wire(n signingCertNode) {
	s := n.server
	s.cfg.HA = &config.HAConfig{Mode: "cluster"}
	s.SetApprovalHook(&AlwaysApproveHook{})       // a registration is answered with its certificate
	s.cfg.Transport.ExternalAddress = "localhost" // named in the answer to a registration
	s.registrationTokenStore = c.tokens
	s.certProvisioningService = service.NewCertificateProvisioningService(n.certMgr, logging.NewNoopLogger())
	s.controllerService.SetStewardStore(c.storage.GetStewardStore())
	s.SetPendingStore(c.storage.GetPendingRegistrationStore())
	s.SetPendingRefreshStore(c.storage.GetPendingRefreshStore())
	s.SetRefreshPolicyStore(c.storage.GetRefreshPolicyStore())
	s.SetNonceStore(c.storage.GetNonceStore())
	s.SetAuditStore(c.storage.GetAuditStore())
	s.SetRegistry(registry.NewRegistry())
}

// restart starts a node again on n's certificate directory.
func (c *stewardCertCluster) restart(t *testing.T, n signingCertNode) signingCertNode {
	t.Helper()
	restarted := c.startNode(t, n.certMgr)
	c.wire(restarted)
	restarted.server.stewardCertificatesWG.Wait()
	return restarted
}

// stewardIssue is the answer to one request for a steward certificate.
type stewardIssue struct {
	rec       *httptest.ResponseRecorder
	stewardID string // empty when the controller names it and the request failed
}

// register registers a new steward through n, which issues its certificate at once.
func (c *stewardCertCluster) register(t *testing.T, n signingCertNode) stewardIssue {
	t.Helper()
	rec := postRegister(n.server, stewardCertToken)
	var resp RegistrationResponse
	if rec.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	}
	return stewardIssue{rec, resp.StewardID}
}

// claimRegistration queues an approved registration and collects it through n.
func (c *stewardCertCluster) claimRegistration(t *testing.T, n signingCertNode) stewardIssue {
	t.Helper()
	const pendingID, stewardID = "pending-steward-cert", "steward-claimed"
	store := c.storage.GetPendingRegistrationStore()
	now := time.Now().UTC()
	require.NoError(t, store.AddPending(context.Background(), &business.PendingRegistrationEntry{
		PendingID: pendingID, StewardID: stewardID, TenantID: stewardCertTenant, TokenStr: stewardCertToken,
		SourceIP: "10.0.0.1", RegisteredAt: now, ExpiresAt: now.Add(time.Hour),
		Status: business.PendingRegistrationStatusPending, CSRPEM: testValidCSRPEM,
	}))
	require.NoError(t, store.UpdateStatus(context.Background(), pendingID, business.PendingRegistrationStatusApproved))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/registration/status/"+pendingID, nil)
	req.Header.Set("Authorization", "Bearer "+stewardCertToken)
	return stewardIssue{serveRequest(n.server, req), stewardID}
}

// refreshSteward is the steward that addRefreshSteward registers.
const refreshSteward = "steward-refreshed"

// addRefreshSteward registers a steward with a device key, under a policy that accepts its refresh.
func (c *stewardCertCluster) addRefreshSteward(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv := newTestEd25519KeyPair(t)
	seedSteward(t, c.storage.GetStewardStore(), &business.StewardRecord{
		ID: refreshSteward, TenantID: stewardCertTenant, DeviceID: testDeviceID,
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
	})
	require.NoError(t, c.storage.GetRefreshPolicyStore().SetPolicy(context.Background(),
		&business.RefreshPolicy{TenantID: stewardCertTenant, Mode: "auto_accept"}))
	return priv
}

// refreshWith runs the refresh handshake of refreshSteward on n with its device key.
func refreshWith(t *testing.T, n signingCertNode, priv ed25519.PrivateKey) *httptest.ResponseRecorder {
	t.Helper()
	challenge := issueChallenge(t, n.server, testDeviceID, stewardCertTenant)
	return postComplete(n.server, testDeviceID, buildValidCompleteRequest(t, testDeviceID, stewardCertTenant, challenge, priv, nil))
}

// refresh refreshes a known steward's certificate through n.
func (c *stewardCertCluster) refresh(t *testing.T, n signingCertNode) stewardIssue {
	t.Helper()
	return stewardIssue{refreshWith(t, n, c.addRefreshSteward(t)), refreshSteward}
}

// provisionThroughRoute asks n's provisioning route for a certificate. An empty commonName takes the default.
func provisionThroughRoute(t *testing.T, n signingCertNode, stewardID, commonName string) stewardIssue {
	t.Helper()
	body, err := json.Marshal(CertificateProvisionRequest{StewardID: stewardID, CommonName: commonName})
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	n.server.router.ServeHTTP(rec, makeAdminRequest(t, http.MethodPost, "/api/v1/certificates/provision",
		strings.NewReader(string(body))))
	if commonName == "" {
		commonName = stewardID
	}
	return stewardIssue{rec, commonName}
}

func (c *stewardCertCluster) provision(t *testing.T, n signingCertNode) stewardIssue {
	t.Helper()
	return provisionThroughRoute(t, n, "steward-provisioned", "")
}

// provisionedSerial is provisionThroughRoute for a request that must succeed.
func provisionedSerial(t *testing.T, n signingCertNode, stewardID string) string {
	t.Helper()
	issued := provisionThroughRoute(t, n, stewardID, "")
	require.Equal(t, http.StatusCreated, issued.rec.Code, issued.rec.Body.String())
	var resp struct {
		Data CertificateProvisionResult `json:"data"`
	}
	require.NoError(t, json.Unmarshal(issued.rec.Body.Bytes(), &resp))
	return resp.Data.SerialNumber
}

// issuedSerial issues stewardID a certificate on n as a registration does: n signs it over
// the steward's own key and records it before it is handed out. It is for a test that needs
// a certificate to act on, and is cheaper than provisionedSerial, where n makes an RSA key.
func issuedSerial(t *testing.T, n signingCertNode, stewardID string) string {
	t.Helper()
	issued := issueTestClientCert(t, n.certMgr, &cert.ClientCertConfig{
		CommonName: stewardID, Organization: "CFGMS Stewards", ClientID: stewardID, ValidityDays: 365})
	require.NoError(t, n.server.recordIssuedStewardCertificate(context.Background(), stewardCertificateOf(issued)))
	return issued.SerialNumber
}

type stewardIssuePath struct {
	name  string
	issue func(*stewardCertCluster, *testing.T, signingCertNode) stewardIssue
}

func stewardIssuePaths() []stewardIssuePath {
	return []stewardIssuePath{
		{"immediate registration", (*stewardCertCluster).register},
		{"claimed registration", (*stewardCertCluster).claimRegistration},
		{"refresh", (*stewardCertCluster).refresh},
		{"provision", (*stewardCertCluster).provision},
	}
}

// stewardRecords returns the metadata of the records n finds for stewardID, by serial.
func stewardRecords(t *testing.T, n signingCertNode, stewardID string) map[string]map[string]string {
	t.Helper()
	metas, err := n.server.listCertificateRecords(context.Background(),
		stewardCertificateSecretType, stewardCertificateRecordPrefix(stewardID))
	require.NoError(t, err)
	records := make(map[string]map[string]string, len(metas))
	for _, meta := range metas {
		records[meta.Metadata[signingCertificateMetaSerial]] = meta.Metadata
	}
	return records
}

func currentOf(t *testing.T, n signingCertNode, stewardID string) currentStewardCertificate {
	t.Helper()
	current, _, err := n.server.currentStewardCertificate(context.Background(), stewardID)
	require.NoError(t, err)
	return current
}

// requireNoPrivateKey checks the stored content of one steward record.
func requireNoPrivateKey(t *testing.T, n signingCertNode, stewardID, serial string) {
	t.Helper()
	record, err := n.server.readCertificateRecord(context.Background(), stewardCertificateRecordPrefix(stewardID)+serial)
	require.NoError(t, err)
	require.NotNil(t, record)
	content, err := json.Marshal(record)
	require.NoError(t, err)
	assert.NotContains(t, string(content), "PRIVATE KEY")
}

// requireRecorded checks that n has exactly one record for stewardID, with every field of the
// certificate, and names it as the last one issued.
func requireRecorded(t *testing.T, n signingCertNode, stewardID string) {
	t.Helper()
	records := stewardRecords(t, n, stewardID)
	require.Len(t, records, 1)
	for serial, fields := range records {
		assert.NotEmpty(t, serial)
		assert.Equal(t, stewardID, fields[stewardCertificateMetaCommonName])
		for _, name := range []string{stewardCertificateMetaIssuedAt, stewardCertificateMetaExpiresAt} {
			_, err := time.Parse(time.RFC3339, fields[name])
			assert.NoError(t, err, name)
		}
		assert.Equal(t, currentStewardCertificate{LastIssued: serial}, currentOf(t, n, stewardID))
		requireNoPrivateKey(t, n, stewardID, serial)
	}
}

func TestStewardCertificateRecords_EveryIssuePathIsKnownToTheOtherNode(t *testing.T) {
	for _, path := range stewardIssuePaths() {
		t.Run(path.name, func(t *testing.T) {
			c := newStewardCertCluster(t)
			issued := path.issue(c, t, c.first)
			require.Less(t, issued.rec.Code, http.StatusMultipleChoices, issued.rec.Body.String())
			require.NotEmpty(t, issued.stewardID)
			requireRecorded(t, c.second, issued.stewardID)
		})
	}
}

func TestStewardCertificateRecords_ProvisionIsFiledUnderTheCommonName(t *testing.T) {
	tests := []struct{ name, stewardID, commonName, filedUnder string }{
		{"default common name", "steward-default", "", "steward-default"},
		{"common name of another steward ID", "steward-asked", "steward-named", "steward-named"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newStewardCertCluster(t)
			issued := provisionThroughRoute(t, c.first, tt.stewardID, tt.commonName)
			require.Equal(t, http.StatusCreated, issued.rec.Code, issued.rec.Body.String())
			requireRecorded(t, c.second, tt.filedUnder)
			if tt.filedUnder != tt.stewardID {
				assert.Empty(t, stewardRecords(t, c.second, tt.stewardID))
				assert.Equal(t, currentStewardCertificate{}, currentOf(t, c.second, tt.stewardID))
			}
		})
	}
}

// requireStewardCertificatesRevoked checks that n's directory holds at least one steward
// certificate and that every one of them is revoked.
func requireStewardCertificatesRevoked(t *testing.T, n signingCertNode) {
	t.Helper()
	infos, err := n.certMgr.ListCertificates()
	require.NoError(t, err)
	found := 0
	for _, info := range infos {
		if _, ok := n.server.localStewardCertificate(info); !ok {
			continue
		}
		found++
		revoked, err := n.certMgr.IsRevoked(info.SerialNumber)
		require.NoError(t, err)
		assert.True(t, revoked, "certificate %s of %s", info.SerialNumber, info.CommonName)
	}
	assert.Positive(t, found, "a certificate was signed")
}

func TestStewardCertificateRecords_IssueFailsWhenARecordCannotBeWritten(t *testing.T) {
	faults := []struct{ name, prefix string }{
		{"record write", stewardCertificateKeyPrefix},
		{"entry write", currentStewardCertificateKeyPrefix},
	}
	for _, fault := range faults {
		for _, path := range stewardIssuePaths() {
			t.Run(fault.name+"/"+path.name, func(t *testing.T) {
				c := newStewardCertCluster(t)
				store := c.first.failRecords()
				store.prefixes, store.writesOnly = []string{fault.prefix}, true

				issued := path.issue(c, t, c.first)
				assert.GreaterOrEqual(t, issued.rec.Code, http.StatusMultipleChoices, issued.rec.Body.String())
				assert.NotContains(t, issued.rec.Body.String(), "BEGIN CERTIFICATE")
				requireStewardCertificatesRevoked(t, c.first)
			})
		}
	}
}

// generateClient puts a client certificate into n's directory without a record.
func generateClient(t *testing.T, n signingCertNode, commonName string, validityDays int, modify func(*x509.Certificate)) string {
	t.Helper()
	issued := issueTestOperatorCert(t, n.certMgr, &cert.ClientCertConfig{
		CommonName: commonName, ValidityDays: validityDays, ClientID: commonName,
		TemplateModifier: func(template *x509.Certificate) {
			if validityDays < 0 {
				template.NotBefore = template.NotAfter.Add(-time.Hour)
			}
			if modify != nil {
				modify(template)
			}
		},
	})
	return issued.SerialNumber
}

// allStewardRecords returns every steward record n finds, by key, with its stored version.
func allStewardRecords(t *testing.T, n signingCertNode) map[string]int {
	t.Helper()
	metas, err := n.server.listCertificateRecords(context.Background(), stewardCertificateSecretType, stewardCertificateKeyPrefix)
	require.NoError(t, err)
	versions := make(map[string]int, len(metas))
	for _, meta := range metas {
		versions[meta.Key] = meta.Version
	}
	return versions
}

func TestStewardCertificateRecords_UnrecordedCertificatesAreRecordedAtStart(t *testing.T) {
	c := newStewardCertCluster(t)
	current := generateClient(t, c.first, "steward-local", 1, nil)
	expired := generateClient(t, c.first, "steward-local", -1, nil)
	generateClient(t, c.first, "signing-marked", 1, cert.SetPayloadSigningMarker)
	generateClient(t, c.first, "admin-marked", 1, cert.SetAdminMarker)
	generateClient(t, c.first, "root-marked", 1, cert.SetRootScopeMarker)
	server, err := c.first.certMgr.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "server-local", DNSNames: []string{"server-local"}, ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	require.Empty(t, allStewardRecords(t, c.second), "sanity: no record exists before the first node starts again")

	c.restart(t, c.first)
	records := allStewardRecords(t, c.second)
	assert.Contains(t, records, stewardCertificateRecordPrefix("steward-local")+current)
	assert.Contains(t, records, stewardCertificateRecordPrefix("steward-local")+expired)
	assert.Len(t, records, 2)
	for _, other := range []string{"signing-marked", "admin-marked", "root-marked", server.CommonName} {
		assert.Empty(t, stewardRecords(t, c.second, other), other)
	}

	c.restart(t, c.first)
	assert.Equal(t, records, allStewardRecords(t, c.second), "starting again changes no record")
	assert.Equal(t, currentStewardCertificate{}, currentOf(t, c.second, "steward-local"))
}

func TestStewardCertificateRecords_OwnPeerCertificateIsNotRecorded(t *testing.T) {
	const nodeID = "node-a-0001"
	c := newStewardCertCluster(t)
	generateClient(t, c.first, nodeID, 1, nil)
	steward := generateClient(t, c.first, "steward-beside", 1, nil)
	c.first.server.haManager = newRolloutHAManager(t, nodeID)

	require.NoError(t, c.first.server.recordLocalStewardCertificates(context.Background()))
	records := allStewardRecords(t, c.second)
	assert.Contains(t, records, stewardCertificateRecordPrefix("steward-beside")+steward)
	assert.Len(t, records, 1)
}

func TestStewardCertificateRecords_FailedStartStepIsRepeated(t *testing.T) {
	c := newStewardCertCluster(t)
	serial := generateClient(t, c.first, "steward-late", 1, nil)
	c.first.failRecords().failures = 2

	synctest.Test(t, func(t *testing.T) {
		started, attempted := time.Now(), make(chan struct{})
		c.first.server.recordLocalStewardCertificatesUntilDone(t.Context(), attempted)
		<-attempted
		assert.Equal(t, 2*stewardCertificateRetryInterval, time.Since(started))
	})
	assert.Contains(t, stewardRecords(t, c.second, "steward-late"), serial)
}

func TestStewardCertificateRecords_StartStepEndsWithTheServer(t *testing.T) {
	c := newStewardCertCluster(t)
	c.first.failRecords()

	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 3*stewardCertificateRetryInterval/2)
		defer cancel()
		c.first.server.recordLocalStewardCertificatesUntilDone(ctx, make(chan struct{}))
		assert.Equal(t, 3*stewardCertificateRetryInterval/2, time.Since(started))
	})
}

func TestStewardCertificateRecords_AreWrittenWhenTheCallerGoesAway(t *testing.T) {
	const stewardID = "steward-gone"
	c := newStewardCertCluster(t)
	c.first.failRecords().prefixes = []string{} // nothing fails but an ended context
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	require.NoError(t, c.first.server.recordIssuedStewardCertificate(ctx, stewardCertificate{StewardID: stewardID, Serial: "401"}))
	c.first.server.ObserveAcceptedPeer(ctx, stewardID, "402")

	assert.Equal(t, currentStewardCertificate{LastIssued: "401", LastAccepted: "402"}, currentOf(t, c.second, stewardID))
	assert.Contains(t, stewardRecords(t, c.second, stewardID), "401")
	assert.Contains(t, stewardRecords(t, c.second, stewardID), "402")
}

func TestStewardCertificateRecords_WriteOfAnotherNodeInBetweenIsKept(t *testing.T) {
	const stewardID = "steward-between"
	c := newStewardCertCluster(t)
	c.first.server.ObserveAcceptedPeer(context.Background(), stewardID, "501")
	store := c.first.failRecords()
	store.prefixes = []string{}
	store.beforeSwap = func() { c.second.server.ObserveAcceptedPeer(context.Background(), stewardID, "502") }

	require.NoError(t, c.first.server.setCurrentStewardCertificate(context.Background(), stewardID, currentStewardCertificateMetaIssued, "503"))
	assert.Equal(t, currentStewardCertificate{LastIssued: "503", LastAccepted: "502"}, currentOf(t, c.second, stewardID))
}

func TestStewardCertificateRecords_AreNoSigningCertificates(t *testing.T) {
	c := newStewardCertCluster(t)
	serial := provisionedSerial(t, c.first, "steward-no-signer")
	restarted := c.restart(t, c.first)

	require.Contains(t, stewardRecords(t, c.second, "steward-no-signer"), serial)
	for _, n := range []signingCertNode{c.first, c.second, restarted} {
		records, err := n.server.signingCertificateRecords(context.Background())
		require.NoError(t, err)
		assert.Empty(t, records)
		assert.Empty(t, n.roster(t))
	}
}

// connectionContext returns the context of a connection that presents a new certificate of
// stewardID, and that certificate.
func connectionContext(t *testing.T, n signingCertNode, stewardID string) (context.Context, *x509.Certificate) {
	t.Helper()
	issued := issueTestClientCert(t, n.certMgr, &cert.ClientCertConfig{
		CommonName: stewardID, ValidityDays: 1,
	})
	require.NoError(t, n.certMgr.DeleteCertificate(issued.SerialNumber))
	leaf, err := cert.ParseCertificateFromPEM(issued.CertificatePEM)
	require.NoError(t, err)
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{
		State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}},
	}}), leaf
}

func TestStewardCertificateRecords_ConnectionRecordsAnUnknownCertificate(t *testing.T) {
	const stewardID = "steward-connecting"
	tests := []struct {
		name         string
		observe      func(s *Server, ctx context.Context, serial string)
		lastAccepted bool
	}{
		{"accepted", func(s *Server, ctx context.Context, serial string) { s.ObserveAcceptedPeer(ctx, stewardID, serial) }, true},
		{"admitted only", func(s *Server, ctx context.Context, serial string) { s.ObserveAdmittedPeer(ctx, stewardID, serial) }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newStewardCertCluster(t)
			ctx, leaf := connectionContext(t, c.first, stewardID)
			serial := leaf.SerialNumber.String()
			require.Empty(t, stewardRecords(t, c.second, stewardID))

			tt.observe(c.first.server, ctx, serial)

			records := stewardRecords(t, c.second, stewardID)
			require.Contains(t, records, serial)
			assert.NotContains(t, records[serial], signingCertificateMetaClientID, "a connection does not tell it")
			assert.Equal(t, leaf.NotBefore.UTC().Format(time.RFC3339), records[serial][stewardCertificateMetaIssuedAt])
			assert.Equal(t, leaf.NotAfter.UTC().Format(time.RFC3339), records[serial][stewardCertificateMetaExpiresAt])
			want := currentStewardCertificate{}
			if tt.lastAccepted {
				want.LastAccepted = serial
			}
			assert.Equal(t, want, currentOf(t, c.second, stewardID))
		})
	}
}

func TestStewardCertificateRecords_LastAcceptedFollowsTheConnection(t *testing.T) {
	const stewardID = "steward-returning"
	c := newStewardCertCluster(t)
	issued := provisionedSerial(t, c.first, stewardID)
	for _, serial := range []string{"101", "102", "101"} {
		c.first.server.ObserveAcceptedPeer(context.Background(), stewardID, serial)
		assert.Equal(t, currentStewardCertificate{LastIssued: issued, LastAccepted: serial},
			currentOf(t, c.second, stewardID))
	}
}

func TestStewardCertificateRecords_FailedObservationIsTriedAgain(t *testing.T) {
	const stewardID = "steward-retried"
	c := newStewardCertCluster(t)
	c.first.server.ObserveAcceptedPeer(context.Background(), stewardID, "201")
	before := currentOf(t, c.second, stewardID)

	faulty := c.first.failRecords()
	assert.NotPanics(t, func() { c.first.server.ObserveAcceptedPeer(context.Background(), stewardID, "202") })
	assert.Equal(t, before, currentOf(t, c.second, stewardID))
	assert.NotContains(t, stewardRecords(t, c.second, stewardID), "202")

	c.first.server.secretStore = faulty.SecretStore
	c.first.server.ObserveAcceptedPeer(context.Background(), stewardID, "202")
	assert.Equal(t, "202", currentOf(t, c.second, stewardID).LastAccepted)
	assert.Contains(t, stewardRecords(t, c.second, stewardID), "202")
}

func TestStewardCertificateRecords_OtherNodeReadsTheNewEntry(t *testing.T) {
	const stewardID = "steward-reissued"
	c := newStewardCertCluster(t)
	first := provisionedSerial(t, c.first, stewardID)
	require.Equal(t, first, currentOf(t, c.second, stewardID).LastIssued)

	second := provisionedSerial(t, c.first, stewardID)
	require.NotEqual(t, first, second)
	assert.Equal(t, second, currentOf(t, c.second, stewardID).LastIssued)
}

func TestStewardCertificateRecords_PrefixListsOneStewardOnly(t *testing.T) {
	c := newStewardCertCluster(t)
	short := provisionedSerial(t, c.first, "steward-1")
	long := provisionedSerial(t, c.first, "steward-10")

	for stewardID, serial := range map[string]string{"steward-1": short, "steward-10": long} {
		records := stewardRecords(t, c.second, stewardID)
		assert.Len(t, records, 1, stewardID)
		assert.Contains(t, records, serial, stewardID)
	}
}

func TestStewardCertificateRecords_ConcurrentWritesOfBothFieldsAreKept(t *testing.T) {
	c := newStewardCertCluster(t)
	for _, stewardID := range []string{"steward-both-a", "steward-both-b", "steward-both-c", "steward-both-d", "steward-both-e"} {
		writes := []struct {
			node          signingCertNode
			field, serial string
		}{
			{c.first, currentStewardCertificateMetaIssued, "301"},
			{c.second, currentStewardCertificateMetaAccepted, "302"},
		}
		errs := make([]error, len(writes))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i, write := range writes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs[i] = write.node.server.setCurrentStewardCertificate(context.Background(), stewardID, write.field, write.serial)
			}()
		}
		close(start)
		wg.Wait()

		for _, err := range errs {
			require.NoError(t, err)
		}
		want := currentStewardCertificate{LastIssued: "301", LastAccepted: "302"}
		assert.Equal(t, want, currentOf(t, c.first, stewardID), stewardID)
		assert.Equal(t, want, currentOf(t, c.second, stewardID), stewardID)
	}
}
