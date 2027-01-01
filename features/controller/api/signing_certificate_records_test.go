// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/cert"
	certinterfaces "github.com/cfgis/cfgms/pkg/cert/interfaces"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	storageinterfaces "github.com/cfgis/cfgms/pkg/storage/interfaces"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// signingCertNode is one controller node: its own certificate directory, and the storage,
// revocation list and secret store it shares with the other node.
type signingCertNode struct {
	server  *Server
	certMgr *cert.Manager
}

type signingCertCluster struct {
	storage     *storageinterfaces.StorageManager
	dataDir     string
	revocations *revocationFaultStore
	first       signingCertNode
	second      signingCertNode
}

func newSigningCertCluster(t *testing.T) *signingCertCluster {
	t.Helper()
	fileStore, err := cert.NewFileRevocationStore(t.TempDir())
	require.NoError(t, err)
	revocations := &revocationFaultStore{RevocationStore: fileStore}

	c := &signingCertCluster{storage: pkgtesting.SetupTestStorage(t), dataDir: t.TempDir(), revocations: revocations}
	c.first = c.startNode(t, clusterNodeCertManager(t, revocations))
	c.second = c.startNode(t, clusterNodeCertManager(t, revocations))
	seedTenantTree(t, c.first.server)
	return c
}

func clusterNodeCertManager(t *testing.T, revocations certinterfaces.RevocationStore) *cert.Manager {
	t.Helper()
	cursor, err := cert.NewFileSigningCursorStore(t.TempDir())
	require.NoError(t, err)
	certMgr := sharedStoreCertManager(t, revocations, cursor)
	ensureSharedSigningCertificate(t, certMgr)
	return certMgr
}

// startNode starts a server on certMgr's certificate directory. Called again with the same
// certMgr, it is that node started again.
func (c *signingCertCluster) startNode(t *testing.T, certMgr *cert.Manager) signingCertNode {
	t.Helper()
	return signingCertNode{server: newCertTestServer(t, c.storage, certMgr, c.dataDir), certMgr: certMgr}
}

// roster returns the serials of authorized_x509_signers in the manifest n serves.
func (n signingCertNode) roster(t *testing.T) []string {
	t.Helper()
	return rosterSerials(n.manifest(t).AuthorizedX509Signers)
}

func (n signingCertNode) manifest(t *testing.T) RevocationManifest {
	t.Helper()
	rec, body := getRevocationManifest(t, n.server, n.certMgr)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return body.Manifest
}

// requestSigningCredential asks n for a payload-signing certificate through the route, as a
// root-scope account, and returns the response and the account's username.
func (n signingCertNode) requestSigningCredential(t *testing.T, name string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	adminCert := issueUnboundSigningCredentialAdminCert(t, n.certMgr, name)
	accountID := bindSigningCredentialAdminCert(t, n.server, adminCert)
	_, pubPEM := generateSigningCredentialTestKey(t)
	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/signing-credential/request", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, n.server, accountID, req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	n.server.router.ServeHTTP(rec, req)
	return rec, "user-" + accountID
}

// issueSigningCredential is requestSigningCredential for a request that must succeed; it
// returns the certificate's serial.
func (n signingCertNode) issueSigningCredential(t *testing.T, name string) string {
	t.Helper()
	rec, _ := n.requestSigningCredential(t, name)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var resp struct {
		Data SigningCredentialResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data.SerialNumber
}

// collectSigningCredential runs lodge, approve and collect on n for a certificate that carries
// the admin and payload-signing markers, on a root-tenant account that may sign.
func (n signingCertNode) collectSigningCredential(t *testing.T, username string) renewalFixture {
	t.Helper()
	createManifestAccount(t, n.server, AccountRequest{
		Username: username, TenantID: testRootTenantID, Permissions: []string{OperatorPayloadSignGrant},
	})
	return issueRenewableCredentialOnto(t, n.server, testRootTenantID, accountIDOf(t, n.server, username), username,
		ApproveCredentialRequestBody{GrantAdminMarker: true, GrantPayloadSigningMarker: true},
		certifiedRootScopeApprover("approver-"+username))
}

// adminGet serves path on n for an unscoped admin and decodes the data field into out.
func (n signingCertNode) adminGet(t *testing.T, path string, out any) int {
	t.Helper()
	rec := httptest.NewRecorder()
	n.server.router.ServeHTTP(rec, makeAdminRequest(t, http.MethodGet, path, nil))
	if rec.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &struct {
			Data any `json:"data"`
		}{Data: out}))
	}
	return rec.Code
}

// listedRows returns the rows for serial in n's certificate list.
func (n signingCertNode) listedRows(t *testing.T, query, serial string) []CertificateInfo {
	t.Helper()
	var all, rows []CertificateInfo
	require.Equal(t, http.StatusOK, n.adminGet(t, "/api/v1/certificates"+query, &all))
	for _, row := range all {
		if row.SerialNumber == serial {
			rows = append(rows, row)
		}
	}
	return rows
}

func TestSigningCertificateRecords_IssuedByRequestIsInEveryNodesRoster(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	serial := c.first.issueSigningCredential(t, "operator-request")

	_, err := c.second.certMgr.GetCertificate(serial)
	require.Error(t, err, "sanity: the second node's certificate directory does not hold the certificate")
	assert.Equal(t, []string{serial}, c.second.roster(t))
	assert.Equal(t, []string{serial}, c.first.roster(t), "the issuing node lists it once")
}

func TestSigningCertificateRecords_CollectedAndRenewedAreInEveryNodesRoster(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	collected := c.first.collectSigningCredential(t, "collect-operator")
	assert.Contains(t, c.second.roster(t), collected.oldSerial)

	rec, _ := renewCredential(t, c.first.server, withNotAfter(collected.oldCert, time.Now().UTC().Add(10*24*time.Hour)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, c.second.roster(t), decodeRenewResponse(t, rec).SerialNumber)
}

func TestSigningCertificateRecords_CollectedWithoutSigningMarkerIsNotRecorded(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	fx := issueRenewableCredential(t, c.first.server, testRootTenantID, "collect-admin-only",
		ApproveCredentialRequestBody{GrantAdminMarker: true}, certifiedRootScopeApprover("approver-admin-only"))

	assert.Empty(t, c.second.listedRows(t, "", fx.oldSerial))
	assert.Equal(t, http.StatusNotFound, c.second.adminGet(t, "/api/v1/certificates/"+fx.oldSerial, nil))
}

func TestSigningCertificateRecords_UnrecordedCertificatesAreRecordedAtStart(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	createManifestAccount(t, c.first.server, AccountRequest{
		Username: "before-records", TenantID: "msp-a", Permissions: []string{OperatorPayloadSignGrant},
	})
	id := accountIDOf(t, c.first.server, "before-records")
	serial := issueRosterCert(t, c.first.certMgr, id, boundSigningMarker(id))
	unbound := issueRosterCert(t, c.first.certMgr, id, cert.SetPayloadSigningMarker)
	adminOnly := issueRosterCert(t, c.first.certMgr, id, cert.SetAdminMarker)
	expired := issueExpiredRosterCert(t, c.first.certMgr, id)
	require.NotContains(t, c.second.roster(t), serial, "sanity: no record exists before the first node starts again")

	restarted := c.startNode(t, c.first.certMgr)
	assert.Equal(t, []string{serial}, c.second.roster(t))
	assert.Equal(t, []string{serial}, restarted.roster(t))
	for _, other := range []string{unbound, adminOnly, expired} {
		assert.Empty(t, c.second.listedRows(t, "", other), "only unexpired account-bound payload-signing certificates are recorded")
	}

	records, err := c.second.server.signingCertificateRecords(context.Background())
	require.NoError(t, err)
	c.startNode(t, c.first.certMgr)
	again, err := c.second.server.signingCertificateRecords(context.Background())
	require.NoError(t, err)
	assert.Equal(t, records, again, "starting again changes no record")
}

func issueExpiredRosterCert(t *testing.T, certMgr *cert.Manager, accountID string) string {
	t.Helper()
	issued := issueTestOperatorCert(t, certMgr, &cert.ClientCertConfig{
		CommonName: "roster-signer", ValidityDays: -1, ClientID: accountID,
		TemplateModifier: func(template *x509.Certificate) {
			template.NotBefore = template.NotAfter.Add(-time.Hour)
			boundSigningMarker(accountID)(template)
		},
	})
	return issued.SerialNumber
}

func TestSigningCertificateRecords_RosterFollowsAccountAuthorityOnEveryNode(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	serial := c.first.collectSigningCredential(t, "authority-operator").oldSerial
	assertOnBoth := func(want []string, why string) {
		t.Helper()
		assert.ElementsMatch(t, want, c.first.roster(t), "first node: %s", why)
		assert.ElementsMatch(t, want, c.second.roster(t), "second node: %s", why)
	}
	update := func(req AccountUpdateRequest) {
		t.Helper()
		rec := putAccount(t, c.first.server, testAdminPrincipal(), "authority-operator", req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	}
	assertOnBoth([]string{serial}, "listed while the account may sign")

	disabled, enabled := true, false
	update(AccountUpdateRequest{Disabled: &disabled})
	assertOnBoth(nil, "the account is disabled")
	update(AccountUpdateRequest{Disabled: &enabled})
	assertOnBoth([]string{serial}, "the account is enabled again")

	reduced := []string{"steward:list"}
	update(AccountUpdateRequest{Permissions: &reduced})
	assertOnBoth(nil, "the account lost operator-payload:sign")
}

func TestSigningCertificateRecords_ListGetAndRevokeThroughAnotherNode(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	serial := c.first.issueSigningCredential(t, "operator-revoked")

	rows := c.second.listedRows(t, "", serial)
	require.Len(t, rows, 1)
	assert.Len(t, c.first.listedRows(t, "", serial), 1, "a node with both the file and the record lists it once")
	assert.Equal(t, "acct-operator-revoked", rows[0].StewardID)
	assert.True(t, rows[0].IsValid)
	assert.False(t, rows[0].IssuedAt.IsZero())
	assert.Len(t, c.second.listedRows(t, "?steward_id="+rows[0].CommonName, serial), 1, "the common-name filter finds it")
	assert.Empty(t, c.second.listedRows(t, "?steward_id=someone-else", serial))

	var fromFirst, fromSecond CertificateInfo
	require.Equal(t, http.StatusOK, c.first.adminGet(t, "/api/v1/certificates/"+serial, &fromFirst))
	require.Equal(t, http.StatusOK, c.second.adminGet(t, "/api/v1/certificates/"+serial, &fromSecond))
	// The certificate directory keeps the expiry to the nanosecond and in the node's time zone, the
	// certificate to the second and in UTC.
	fromFirst.ExpiresAt = fromFirst.ExpiresAt.Truncate(time.Second).UTC()
	fromSecond.ExpiresAt = fromSecond.ExpiresAt.UTC()
	assert.Equal(t, fromFirst, fromSecond)
	assert.Equal(t, serial, fromSecond.SerialNumber)

	path := "/api/v1/certificates/" + serial + "/revoke"
	rec := httptest.NewRecorder()
	c.second.server.router.ServeHTTP(rec, makeAdminRequestWithPresence(t, c.second.server, http.MethodPost, path, nil, "certificate:revoke"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, c.first.manifest(t).RevokedSerials, serial)
	assert.Contains(t, c.second.manifest(t).RevokedSerials, serial)
}

func TestSigningCertificateRecords_UnknownSerialIsNotFound(t *testing.T) {
	c := newSigningCertCluster(t)
	assert.Equal(t, http.StatusNotFound, c.second.adminGet(t, "/api/v1/certificates/123456789", nil))
}

// revocationFaultStore is a real revocation store that refuses new revocations while failing.
type revocationFaultStore struct {
	certinterfaces.RevocationStore
	failing bool
	// failed counts the revocations that failed.
	failed int
}

func (s *revocationFaultStore) Revoke(ctx context.Context, entry certinterfaces.RevocationEntry) error {
	if s.failing {
		s.failed++
		return errors.New("revocation storage unavailable")
	}
	return s.RevocationStore.Revoke(ctx, entry)
}

// recordFaultStore is a real secret store that fails for certificate records only: the
// payload-signing records, the steward records and the entries on stewards' current certificates.
// A call whose context has ended fails, as it does on a database.
type recordFaultStore struct {
	secretsif.SecretStore
	// onStore, when set, runs before a payload-signing or steward record write fails.
	onStore func()
	// prefixes, when set, are the only key prefixes that fail.
	prefixes []string
	// writesOnly lets reads and lists through.
	writesOnly bool
	// failures, when positive, is how many calls fail before the store works again.
	failures int
	// beforeSwap, when set, runs once, before the next compare-and-swap.
	beforeSwap func()
	// beforeStore and afterStore, when set, run once, before and after the next record write.
	beforeStore, afterStore func()
	// beforeList and afterList, when set, run once, before and after the next listing.
	beforeList, afterList func()
	// beforeEntryRead, when set, runs before each read of an entry on a current certificate.
	beforeEntryRead func()
}

// runOnce clears a hook and runs it.
func runOnce(hook *func()) {
	if run := *hook; run != nil {
		*hook = nil
		run()
	}
}

var errRecordFault = errors.New("record storage unavailable")

func (s *recordFaultStore) fails(key string) bool {
	prefixes := s.prefixes
	if prefixes == nil {
		prefixes = []string{signingCertificateKeyPrefix, stewardCertificateKeyPrefix, currentStewardCertificateKeyPrefix}
	}
	if !slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(key, prefix) }) {
		return false
	}
	if s.failures == 0 {
		return true
	}
	s.failures--
	if s.failures == 0 {
		s.prefixes = []string{}
	}
	return true
}

func (s *recordFaultStore) failsRead(key string) bool { return !s.writesOnly && s.fails(key) }

func (s *recordFaultStore) StoreSecret(ctx context.Context, req *secretsif.SecretRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.fails(req.Key) {
		if s.onStore != nil {
			s.onStore()
		}
		return errRecordFault
	}
	runOnce(&s.beforeStore)
	err := s.SecretStore.StoreSecret(ctx, req)
	runOnce(&s.afterStore)
	return err
}

func (s *recordFaultStore) CompareAndSwapSecret(ctx context.Context, key string, version int, req *secretsif.SecretRequest) (int, bool, error) {
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	if s.fails(req.Key) {
		return 0, false, errRecordFault
	}
	runOnce(&s.beforeSwap)
	return s.SecretStore.CompareAndSwapSecret(ctx, key, version, req)
}

func (s *recordFaultStore) GetSecret(ctx context.Context, key string) (*secretsif.Secret, error) {
	if s.failsRead(key[strings.LastIndex(key, "/")+1:]) {
		return nil, errRecordFault
	}
	return s.SecretStore.GetSecret(ctx, key)
}

func (s *recordFaultStore) GetTenantSecret(ctx context.Context, tenantID, key string) (*secretsif.Secret, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.beforeEntryRead != nil && strings.HasPrefix(key, currentStewardCertificateKeyPrefix) {
		s.beforeEntryRead()
	}
	if s.failsRead(key) {
		return nil, errRecordFault
	}
	direct, ok := s.SecretStore.(secretsif.TenantSecretAccessor)
	if !ok {
		return nil, errors.New("the wrapped store has no tenant access")
	}
	return direct.GetTenantSecret(ctx, tenantID, key)
}

func (s *recordFaultStore) DeleteTenantSecret(ctx context.Context, tenantID, key string) error {
	direct, ok := s.SecretStore.(secretsif.TenantSecretAccessor)
	if !ok {
		return errors.New("the wrapped store has no tenant access")
	}
	return direct.DeleteTenantSecret(ctx, tenantID, key)
}

func (s *recordFaultStore) ListSecrets(ctx context.Context, filter *secretsif.SecretFilter) ([]*secretsif.SecretMetadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	runOnce(&s.beforeList)
	if s.failsRead(filter.KeyPrefix) {
		return nil, errRecordFault
	}
	metas, err := s.SecretStore.ListSecrets(ctx, filter)
	runOnce(&s.afterList)
	return metas, err
}

// failRecords makes every read and write of a record fail on n.
func (n signingCertNode) failRecords() *recordFaultStore {
	faulty := &recordFaultStore{SecretStore: n.server.secretStore}
	n.server.secretStore = faulty
	return faulty
}

// unrevokedSigningSerials returns the payload-signing certificates in n's certificate directory
// that are not revoked.
func (n signingCertNode) unrevokedSigningSerials(t *testing.T) []string {
	t.Helper()
	infos, err := n.certMgr.ListCertificates()
	require.NoError(t, err)
	var serials []string
	for _, info := range infos {
		stored, err := n.certMgr.GetCertificate(info.SerialNumber)
		require.NoError(t, err)
		bound, err := isBoundSigningCertificate(stored.CertificatePEM)
		require.NoError(t, err)
		revoked, err := n.certMgr.IsRevoked(info.SerialNumber)
		require.NoError(t, err)
		if bound && !revoked {
			serials = append(serials, info.SerialNumber)
		}
	}
	return serials
}

func TestSigningCertificateRecords_RequestFailsWhenRecordCannotBeWritten(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	c.first.failRecords()

	rec, _ := c.first.requestSigningCredential(t, "operator-unrecorded")
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "BEGIN CERTIFICATE")
	assert.Empty(t, c.first.unrevokedSigningSerials(t), "no usable certificate is left behind")
	revoked, err := c.first.certMgr.ListRevoked()
	require.NoError(t, err)
	assert.Len(t, revoked, 1, "the certificate that was signed is revoked")
}

// When the revocation cannot be written either, the certificate must not come back as an
// authorized signer when the node starts again.
func TestSigningCertificateRecords_FailedIssueIsNotRecordedAtNextStart(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	c.first.failRecords()
	c.revocations.failing = true
	rec, _ := c.first.requestSigningCredential(t, "operator-both-fail")
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Empty(t, c.first.unrevokedSigningSerials(t))

	restarted := c.startNode(t, c.first.certMgr)
	assert.Empty(t, restarted.roster(t))
	assert.Empty(t, c.second.roster(t))
}

func TestSigningCertificateRecords_CollectFailsWhenRecordCannotBeWritten(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	fx := lodgeAndApprove(t, c.first.server, testRootTenantID, "collect-unrecorded",
		ApproveCredentialRequestBody{GrantPayloadSigningMarker: true})
	c.first.failRecords()

	rec := collectCredentialRequest(t, c.first.server, fx.requestID, fx.collectSecret)
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Empty(t, c.first.unrevokedSigningSerials(t))
	acct, err := c.first.server.getAccount(context.Background(), fx.accountUser)
	require.NoError(t, err)
	assert.Empty(t, acct.CertBindings, "a certificate that was not issued is not bound")
}

func TestSigningCertificateRecords_RenewalFailsWhenRecordCannotBeWritten(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	fx := c.first.collectSigningCredential(t, "renew-unrecorded")
	c.first.failRecords()

	rec, _ := renewCredential(t, c.first.server, withNotAfter(fx.oldCert, time.Now().UTC().Add(10*24*time.Hour)))
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, []string{fx.oldSerial}, c.first.unrevokedSigningSerials(t), "the old certificate still works, the new one does not")
	acct, err := c.first.server.getAccount(context.Background(), fx.accountUser)
	require.NoError(t, err)
	require.Len(t, acct.CertBindings, 1, "a certificate that was not issued is not left bound")
	assert.Equal(t, fx.oldSerial, acct.CertBindings[0].Serial)
}

// The other node changes the same account between the bind and the failed record write. The binding
// must be removed all the same, and the other node's change must stay.
func TestSigningCertificateRecords_UnbindsAfterAnotherNodeChangedTheAccount(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	fx := lodgeAndApprove(t, c.first.server, testRootTenantID, "collect-changed",
		ApproveCredentialRequestBody{GrantPayloadSigningMarker: true})
	ctx := context.Background()
	c.first.failRecords().onStore = func() {
		acct, err := c.second.server.getAccount(ctx, fx.accountUser)
		require.NoError(t, err)
		require.Len(t, acct.CertBindings, 1, "the certificate is bound before it is recorded")
		require.NoError(t, c.second.server.bindCertOnAccount(ctx, fx.accountUser, CertBinding{Serial: "bound-on-second"}, "test-setup"))
	}

	rec := collectCredentialRequest(t, c.first.server, fx.requestID, fx.collectSecret)
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	acct, err := c.second.server.getAccount(ctx, fx.accountUser)
	require.NoError(t, err)
	require.Len(t, acct.CertBindings, 1)
	assert.Equal(t, "bound-on-second", acct.CertBindings[0].Serial)
}

func TestSigningCertificateRecords_UnbindsAfterTheRequestWasCancelled(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	fx := lodgeAndApprove(t, c.first.server, testRootTenantID, "collect-cancelled",
		ApproveCredentialRequestBody{GrantPayloadSigningMarker: true})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.first.failRecords().onStore = func() {
		acct, err := c.second.server.getAccount(context.Background(), fx.accountUser)
		require.NoError(t, err)
		require.Len(t, acct.CertBindings, 1, "the certificate is bound before it is recorded")
		cancel()
	}

	rec := collectCredentialRequestWithContext(ctx, t, c.first.server, fx.requestID, fx.collectSecret)
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	require.ErrorIs(t, ctx.Err(), context.Canceled, "the request was cancelled before the record write failed")
	acct, err := c.second.server.getAccount(context.Background(), fx.accountUser)
	require.NoError(t, err)
	assert.Empty(t, acct.CertBindings)
}

// fillCertBindings binds certificates to username until no further one can be bound.
func (n signingCertNode) fillCertBindings(t *testing.T, username string) {
	t.Helper()
	for i := range maxCertBindingsPerAccount + 1 {
		err := n.server.bindCertOnAccount(context.Background(), username, CertBinding{Serial: fmt.Sprintf("filler-%d", i)}, "test-setup")
		if errors.Is(err, errBindingCapReached) {
			return
		}
		require.NoError(t, err)
	}
	t.Fatal("the account never reached its binding cap")
}

// When a certificate cannot be bound and cannot be revoked either, no node may know it: every node
// would list it, and authorize its signatures when the account may sign.
func TestSigningCertificateRecords_FailedBindLeavesNoRecord(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// run makes c.first sign a certificate that it cannot bind, and returns the response and
		// the serials every node must still know.
		run func(t *testing.T, c *signingCertCluster) (*httptest.ResponseRecorder, []string)
	}{
		{"collect", func(t *testing.T, c *signingCertCluster) (*httptest.ResponseRecorder, []string) {
			fx := lodgeAndApprove(t, c.first.server, testRootTenantID, "collect-unbound",
				ApproveCredentialRequestBody{GrantPayloadSigningMarker: true})
			c.first.fillCertBindings(t, fx.accountUser)
			c.revocations.failing = true
			return collectCredentialRequest(t, c.first.server, fx.requestID, fx.collectSecret), nil
		}},
		{"renewal", func(t *testing.T, c *signingCertCluster) (*httptest.ResponseRecorder, []string) {
			fx := c.first.collectSigningCredential(t, "renew-unbound")
			c.first.fillCertBindings(t, fx.accountUser)
			c.revocations.failing = true
			rec, _ := renewCredential(t, c.first.server, withNotAfter(fx.oldCert, time.Now().UTC().Add(10*24*time.Hour)))
			return rec, []string{fx.oldSerial}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newSigningCertCluster(t)
			rec, want := tt.run(t, c)
			require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			require.Equal(t, 1, c.revocations.failed, "a certificate was signed, and could not be revoked")
			c.revocations.failing = false

			restarted := c.startNode(t, c.first.certMgr)
			for name, node := range map[string]signingCertNode{"first": c.first, "second": c.second, "first restarted": restarted} {
				records, err := node.server.signingCertificateRecords(context.Background())
				require.NoError(t, err)
				var recorded []string
				for _, record := range records {
					recorded = append(recorded, record.SerialNumber)
				}
				assert.ElementsMatch(t, want, recorded, "records seen by the %s node", name)
				assert.ElementsMatch(t, want, node.roster(t), "roster of the %s node", name)
			}
		})
	}
}

// A read fault must not pass for "no such certificate" or for a complete list.
func TestSigningCertificateRecords_ReadFaultFailsTheRequest(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	serial := c.first.issueSigningCredential(t, "operator-read-fault")
	c.second.failRecords()

	assert.Equal(t, http.StatusInternalServerError, c.second.adminGet(t, "/api/v1/certificates", nil))
	assert.Equal(t, http.StatusInternalServerError, c.second.adminGet(t, "/api/v1/certificates/"+serial, nil))
	rec, _ := getRevocationManifest(t, c.second.server, c.second.certMgr)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.ErrorIs(t, c.second.server.recordLocalSigningCertificates(context.Background()), errRecordFault, "the start step reports the fault for its warning")
}

// One damaged record must not hide the others.
func TestSigningCertificateRecords_UnreadableRecordIsSkipped(t *testing.T) {
	t.Parallel()
	c := newSigningCertCluster(t)
	serial := c.first.issueSigningCredential(t, "operator-beside-damaged")
	require.NoError(t, c.first.server.secretStore.StoreSecret(context.Background(), &secretsif.SecretRequest{
		Key:      signingCertificateKeyPrefix + "42",
		TenantID: signingCertificateRecordTenant,
		Tags:     []string{signingCertificateSecretType},
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: signingCertificateSecretType,
			signingCertificateMetaSerial:    "42",
			signingCertificateMetaPEM:       "not a certificate",
		},
	}))

	assert.Equal(t, []string{serial}, c.second.roster(t))
	assert.Equal(t, http.StatusInternalServerError, c.second.adminGet(t, "/api/v1/certificates/42", nil))
}
