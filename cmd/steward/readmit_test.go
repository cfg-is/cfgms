// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/steward/client"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration/identity"
)

// readmitTestController is the controller's HTTPS side of re-admission backed by
// a real pkg/cert CA: /refresh/challenge, /refresh/complete (issue now, queue, or
// reject), /refresh/claim, /register (counted; issues, queues, or answers
// registerCode) and the status of a queued registration.
type readmitTestController struct {
	server     *httptest.Server
	certMgr    *cert.Manager
	serverCert *cert.Certificate
	caPEM      string
	chain      string // see testIssuer.chain

	completeMode string // "issue" | "queue" | "reject"
	unknown      bool   // challenge answers 404
	revoked      bool   // challenge answers 403: the identity is banned
	registerCode int    // status /register answers with; 200 issues, 202 queues
	// registerBody, when set, is the body of a registration answered with
	// registerCode. beforeRegister, when set, runs before a registration answer.
	registerBody   string
	beforeRegister func()
	// unknownOnce makes the next challenge alone answer 404.
	unknownOnce atomic.Bool
	// omitClientCert leaves client_cert out of an approved answer.
	omitClientCert bool
	// registrations holds the CSR of each queued registration by pending ID, and
	// issuers the root its status answers under when that is not the current one.
	registrations map[string]*x509.CertificateRequest
	issuers       map[string]testIssuer

	mu         sync.Mutex
	pendingCSR *x509.CertificateRequest
	approved   bool
	issuedCert string
	completes  int
	claims     []string // pending IDs claimed
	registers  atomic.Int32

	// lifetime, when set, issues certificates that expire after this long instead of
	// 30 days. certOnly answers with the certificate alone (a tampered steward's
	// response). failComplete answers /refresh/complete with 503. csrKeys records
	// the public key (PKIX DER) of every CSR received.
	lifetime     time.Duration
	certOnly     bool
	failComplete atomic.Bool
	csrKeys      [][]byte

	// signingCertPEM, when set, is the signing certificate a full response
	// carries, as signing_cert and its leaf as server_cert like the real
	// controller. Issuer certificates may follow the leaf.
	signingCertPEM string
	// transportAddress and stewardID are the ones a full response names.
	transportAddress string
	stewardID        string
	// beforeApprovedClaim, when set, runs before an approved claim is answered.
	beforeApprovedClaim func()
}

func newReadmitTestController(t *testing.T, completeMode string) *readmitTestController {
	t.Helper()
	certMgr, serverCert := newPooledCA(t)
	return newReadmitTestControllerOn(t, certMgr, serverCert, completeMode)
}

// newReadmitTestControllerOn is newReadmitTestController on the CA of certMgr,
// which issued serverCert.
func newReadmitTestControllerOn(t *testing.T, certMgr *cert.Manager, serverCert *cert.Certificate, completeMode string) *readmitTestController {
	t.Helper()
	c := &readmitTestController{certMgr: certMgr, serverCert: serverCert, caPEM: caCertOf(t, certMgr), completeMode: completeMode, registerCode: http.StatusServiceUnavailable,
		transportAddress: "127.0.0.1:1", stewardID: "steward-readmitted",
		registrations: map[string]*x509.CertificateRequest{}, issuers: map[string]testIssuer{}}
	c.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { c.serve(t, w, r) }))
	t.Cleanup(c.server.Close)
	return c
}

// serveTLS replaces the plain server with an HTTPS one under serverCert.
func (c *readmitTestController) serveTLS(t *testing.T) {
	t.Helper()
	pair, err := tls.X509KeyPair(c.serverCert.CertificatePEM, c.serverCert.PrivateKeyPEM)
	require.NoError(t, err)
	handler := c.server.Config.Handler
	c.server.Close()
	c.server = httptest.NewUnstartedServer(handler)
	c.server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	c.server.StartTLS()
	t.Cleanup(c.server.Close)
}

// testIssuer is the CA a response is issued by and the CA it names.
type testIssuer struct {
	mgr   *cert.Manager
	caPEM string
	chain string // issuer_chain of the response instead of the one of mgr
}

// setIssuer changes the issuing CA and the named CA from now on.
func (c *readmitTestController) setIssuer(mgr *cert.Manager, caPEM string) {
	c.mu.Lock()
	c.certMgr, c.caPEM, c.chain = mgr, caPEM, ""
	c.mu.Unlock()
}

// setIssuerChain changes the issuer_chain of a response from now on.
func (c *readmitTestController) setIssuerChain(chain string) {
	c.mu.Lock()
	c.chain = chain
	c.mu.Unlock()
}

func (c *readmitTestController) issuer() testIssuer {
	c.mu.Lock()
	defer c.mu.Unlock()
	return testIssuer{mgr: c.certMgr, caPEM: c.caPEM, chain: c.chain}
}

func (c *readmitTestController) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/refresh/challenge"):
		c.handleChallenge(w)
	case strings.HasSuffix(r.URL.Path, "/refresh/complete"):
		c.handleComplete(t, w, r)
	case strings.HasSuffix(r.URL.Path, "/refresh/claim"):
		c.handleClaim(t, w, r)
	case strings.HasSuffix(r.URL.Path, "/api/v1/register"):
		c.handleRegister(t, w, r)
	case strings.Contains(r.URL.Path, "/api/v1/registration/status/"):
		c.handleStatus(t, w, r)
	default:
		http.Error(w, "unexpected path", http.StatusNotFound)
	}
}

func (c *readmitTestController) handleChallenge(w http.ResponseWriter) {
	if c.unknownOnce.Swap(false) || c.unknown {
		http.Error(w, "device not found", http.StatusNotFound)
		return
	}
	if c.revoked {
		http.Error(w, "device is revoked", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"nonce":"dGVzdA","server_ts":1,"expires_in":60}`))
}

func (c *readmitTestController) handleRegister(t *testing.T, w http.ResponseWriter, r *http.Request) {
	n := c.registers.Add(1)
	if c.beforeRegister != nil {
		c.beforeRegister()
	}
	if c.registerCode != http.StatusOK && c.registerCode != http.StatusAccepted {
		http.Error(w, firstNonEmpty(c.registerBody, "registration answered by test"), c.registerCode)
		return
	}
	csr := decodeCSR(t, r)
	if c.registerCode == http.StatusOK {
		c.writeBundle(t, w, csr, "approved", c.issuer())
		return
	}
	id := fmt.Sprintf("registration-%d", n)
	c.mu.Lock()
	c.registrations[id] = csr
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = fmt.Fprintf(w, `{"pending_id":%q,"status":"pending"}`, id)
}

func (c *readmitTestController) handleStatus(t *testing.T, w http.ResponseWriter, r *http.Request) {
	id := filepath.Base(r.URL.Path)
	from := c.issuer()
	c.mu.Lock()
	csr := c.registrations[id]
	if other, ok := c.issuers[id]; ok {
		from = other
	}
	c.mu.Unlock()
	if csr == nil {
		http.Error(w, "pending registration not found", http.StatusNotFound)
		return
	}
	c.writeBundle(t, w, csr, "claimed", from)
}

// decodeCSR reads the csr_pem of a request body.
func decodeCSR(t *testing.T, r *http.Request) *x509.CertificateRequest {
	var body struct {
		CSRPEM string `json:"csr_pem"`
	}
	require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
	block, _ := pem.Decode([]byte(body.CSRPEM))
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	return csr
}

func (c *readmitTestController) handleComplete(t *testing.T, w http.ResponseWriter, r *http.Request) {
	csr := decodeCSR(t, r)

	pub, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	require.NoError(t, err)
	c.mu.Lock()
	c.completes++
	c.csrKeys = append(c.csrKeys, pub)
	c.mu.Unlock()
	if c.failComplete.Load() {
		http.Error(w, "refresh unavailable", http.StatusServiceUnavailable)
		return
	}
	c.mu.Lock()
	mode := c.completeMode
	c.mu.Unlock()
	switch mode {
	case "reject":
		http.Error(w, "refresh rejected by tenant policy", http.StatusForbidden)
	case "queue":
		c.mu.Lock()
		c.pendingCSR = csr
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"queued","pending_id":"refresh-pending-1"}`))
	default:
		c.writeBundle(t, w, csr, "approved", c.issuer())
	}
}

func (c *readmitTestController) handleClaim(t *testing.T, w http.ResponseWriter, r *http.Request) {
	var body struct {
		PendingID string `json:"pending_id"`
	}
	require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
	c.mu.Lock()
	c.claims = append(c.claims, body.PendingID)
	approved, csr := c.approved, c.pendingCSR
	c.mu.Unlock()
	switch {
	case body.PendingID != "refresh-pending-1" || csr == nil:
		http.Error(w, "pending refresh not found", http.StatusNotFound)
	case !approved:
		w.WriteHeader(http.StatusAccepted)
	default:
		if c.beforeApprovedClaim != nil {
			c.beforeApprovedClaim()
		}
		// An approved response is delivered once, as by the real controller.
		c.mu.Lock()
		c.approved, c.pendingCSR = false, nil
		c.mu.Unlock()
		c.writeBundle(t, w, csr, "approved", c.issuer())
	}
}

func (c *readmitTestController) writeBundle(t *testing.T, w http.ResponseWriter, csr *x509.CertificateRequest, status string, from testIssuer) {
	cfg := &cert.ClientCertConfig{CommonName: csr.Subject.CommonName, ClientID: csr.Subject.CommonName, ValidityDays: 30}
	if c.lifetime > 0 {
		lifetime := c.lifetime
		cfg.TemplateModifier = func(tpl *x509.Certificate) {
			tpl.NotBefore = time.Now().Add(-time.Second)
			tpl.NotAfter = time.Now().Add(lifetime)
		}
	}
	issued, err := from.mgr.SignClientCertificateRequest(csr.PublicKey, cfg)
	require.NoError(t, err)
	c.mu.Lock()
	c.issuedCert = string(issued.CertificatePEM)
	signingCertPEM := c.signingCertPEM
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if c.certOnly {
		_ = json.NewEncoder(w).Encode(map[string]string{"status": status, "client_cert": string(issued.CertificatePEM)})
		return
	}
	resp := map[string]string{
		"status":            status,
		"client_cert":       string(issued.CertificatePEM),
		"ca_cert":           from.caPEM,
		"steward_id":        c.stewardID,
		"tenant_id":         "tenant-readmit",
		"transport_address": c.transportAddress,
	}
	if signingCertPEM != "" {
		resp["signing_cert"] = signingCertPEM
		leaf, _ := pem.Decode([]byte(signingCertPEM))
		require.NotNil(t, leaf)
		resp["server_cert"] = string(pem.EncodeToMemory(leaf))
	}
	if c.omitClientCert {
		delete(resp, "client_cert")
	}
	if chain := firstNonEmpty(from.chain, string(issued.IssuerChainPEM)); chain != "" {
		resp["issuer_chain"] = chain
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// setCompleteMode changes how the refresh endpoint answers from now on.
func (c *readmitTestController) setCompleteMode(mode string) {
	c.mu.Lock()
	c.completeMode = mode
	c.mu.Unlock()
}

// setSigningCert changes the signing certificate a full response carries.
func (c *readmitTestController) setSigningCert(certPEM string) {
	c.mu.Lock()
	c.signingCertPEM = certPEM
	c.mu.Unlock()
}

func (c *readmitTestController) approve() {
	c.mu.Lock()
	c.approved = true
	c.mu.Unlock()
}

func newReadmitKeyStore(t *testing.T) identity.KeyStore {
	t.Helper()
	ks, err := identity.NewFileKeyStoreForTesting(t.TempDir())
	require.NoError(t, err)
	_, _, err = ks.GenerateOrLoad(context.Background())
	require.NoError(t, err)
	return ks
}

func readmit(t *testing.T, controller *readmitTestController, dir string, id *StewardIdentity, ks identity.KeyStore) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := readmitWithDeviceKey(ctx, id, ks, dir, "tok", controller.server.URL, trustSourceCompileBaked, "",
		stewardconfig.StewardConfig{}, false, logging.NewLogger("error"))
	return err
}

// TestReadmit_QueuedRequestIsClaimedAfterApproval guards Issue #4532: a re-admission
// queued for approval keeps its CSR key and pending ID, and a later cycle collects
// the approved certificate with that key instead of filing a new request — before
// this, an approval was never delivered and the steward queued forever.
func TestReadmit_QueuedRequestIsClaimedAfterApproval(t *testing.T) {
	dir := t.TempDir()
	controller := newReadmitTestController(t, "queue")
	ks := newReadmitKeyStore(t)
	storedID := &StewardIdentity{StewardID: "steward-q", TenantID: "tenant-q", TransportAddress: "127.0.0.1:1", ServerCertPEM: "server"}

	err := readmit(t, controller, dir, storedID, ks)
	var queued *registration.RefreshPendingError
	require.ErrorAs(t, err, &queued)
	assert.Equal(t, "refresh-pending-1", queued.PendingID)
	pending, err := loadRefreshPendingState(dir)
	require.NoError(t, err)
	require.NotNil(t, pending, "the queued request and its CSR key are persisted")

	err = readmit(t, controller, dir, storedID, ks)
	require.ErrorIs(t, err, registration.ErrRefreshPending, "still queued until an operator approves")
	assert.Equal(t, 1, controller.completes, "the steward claims rather than filing a second request")

	controller.approve()
	blockTLSCredentialSources(t, dir)
	err = readmit(t, controller, dir, storedID, ks)
	require.Error(t, err, "no real transport is listening")
	assert.Contains(t, err.Error(), errNoTLSMaterial, "the approved certificate reached the connect step")
	assert.Equal(t, []string{"refresh-pending-1", "refresh-pending-1"}, controller.claims)

	_, pairErr := tls.X509KeyPair([]byte(controller.issuedCert), []byte(pending.ClientKeyPEM))
	require.NoError(t, pairErr, "the claimed certificate pairs with the key kept for the queued CSR")
	cleared, err := loadRefreshPendingState(dir)
	require.NoError(t, err)
	assert.Nil(t, cleared, "the pending state is cleared once the certificate is collected")
}

// TestReadmit_RejectedReturnsRejected guards Issue #4532: an explicit refusal is
// reported as ErrRefreshRejected (the connect loop keeps asking slowly) and never
// falls through to registration.
func TestReadmit_RejectedReturnsRejected(t *testing.T) {
	controller := newReadmitTestController(t, "reject")
	err := readmit(t, controller, t.TempDir(), &StewardIdentity{StewardID: "steward-r", TenantID: "tenant-r", TransportAddress: "127.0.0.1:1", ServerCertPEM: "server"}, newReadmitKeyStore(t))
	require.ErrorIs(t, err, registration.ErrRefreshRejected)
	assert.Zero(t, controller.registers.Load())
}

// TestReadmit_WithoutStoredIdentityRebuildsFromResponse guards Issue #4532: after a
// 409 the steward has no stored identity record; re-admission rebuilds it from the
// identity the controller returns with the certificate.
func TestReadmit_WithoutStoredIdentityRebuildsFromResponse(t *testing.T) {
	dir := t.TempDir()
	controller := newReadmitTestController(t, "issue")
	blockTLSCredentialSources(t, dir)

	err := readmit(t, controller, dir, nil, newReadmitKeyStore(t))
	require.Error(t, err, "no real transport is listening")
	assert.Contains(t, err.Error(), errNoTLSMaterial, "the bundle built from the response reached the connect step")
}

// connectReadmitted starts the steward through re-admission with its stored
// identity id.
func (h *lifecycleHarness) connectReadmitted(t *testing.T, id StewardIdentity) {
	t.Helper()
	h.connect(t, func(ctx context.Context, cancel context.CancelFunc) (*client.TransportClient, error) {
		return connectWithin(lifecycleConnectBound, cancel, func() (*client.TransportClient, error) {
			return readmitWithDeviceKey(ctx, &id, h.ks, h.dir, "tok", h.controller.server.URL, trustSourceCompileBaked, "",
				stewardconfig.StewardConfig{}, false, logging.NewLogger("error"))
		})
	})
}

// TestReadmit_AtStartReplacesSigningCertificates: a steward re-admitted at process
// start trusts the signing certificate of the approved response and no older one,
// in that process and after the next start from the same directory.
func TestReadmit_AtStartReplacesSigningCertificates(t *testing.T) {
	h, certs := newSigningServer(t, "issue")
	before := h.storedIdentity(t)
	h.controller.transportAddress, h.controller.stewardID = before.TransportAddress, before.StewardID
	h.controller.setSigningCert(certs.current.pem())
	const elsewhere = "elsewhere.example:4433"

	requireOnlyCurrentTrusted := func(start string) {
		id := h.storedIdentity(t)
		requireOnlySigningCert(t, id, certs.current)
		assert.Equal(t, certDER(t, certs.current.pem()).Raw, certDER(t, id.SigningCertPEM).Raw, start)
		assert.Equal(t, "completed", h.sendAdvertise(t, certs.current, before.TransportAddress), start)
		for _, old := range []signingCert{certs.first, certs.old1, certs.old2} {
			assert.Equal(t, rejectionUnauthenticatedReason, h.sendAdvertise(t, old, elsewhere), start)
		}
		assert.Equal(t, before.TransportAddress, h.storedIdentity(t).TransportAddress, "no refused command ran: %s", start)
	}

	h.connectReadmitted(t, before)
	requireOnlyCurrentTrusted("re-admitted process")

	stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	readmitted := h.tc
	require.NoError(t, readmitted.Disconnect(stopCtx))
	h.connectStored(t)
	require.NotSame(t, readmitted, h.tc)
	requireOnlyCurrentTrusted("second start")
	assert.Equal(t, 1, h.completes(), "the second start needs no re-admission")
}

// readmitUnreachable re-admits a steward whose transport address nobody answers,
// ends the connect once the issued client certificate is in the certificate store
// and returns the stored identity, which is saved before that.
func readmitUnreachable(t *testing.T, controller *readmitTestController, dir string, id *StewardIdentity) StewardIdentity {
	t.Helper()
	controller.transportAddress = unusedUDPAddr(t)
	ks := newReadmitKeyStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := readmitWithDeviceKey(ctx, id, ks, dir, "tok", controller.server.URL, trustSourceCompileBaked, "",
			stewardconfig.StewardConfig{}, false, logging.NewLogger("error"))
		done <- err
	}()
	require.Eventually(t, func() bool {
		certMgr, err := loadStoredCertManager(dir)
		if err != nil {
			return false // not written yet
		}
		stored, err := certMgr.GetClientCertificate(context.Background())
		if err != nil {
			return false
		}
		controller.mu.Lock()
		defer controller.mu.Unlock()
		block, _ := pem.Decode([]byte(controller.issuedCert))
		return block != nil && bytes.Equal(block.Bytes, stored.Certificate[0])
	}, 30*time.Second, 50*time.Millisecond, "the new client certificate is stored")
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, errStoredIdentityUnreachable, "no transport is listening")
	case <-time.After(30 * time.Second):
		t.Fatal("the cancelled connect did not return")
	}
	stored, err := loadIdentity(dir)
	require.NoError(t, err)
	require.NotNil(t, stored)
	return *stored
}

// requireSameTrust checks that no certificate that verifies commands, nor the
// overlap deadline, differs between the two identities.
func requireSameTrust(t *testing.T, want, got StewardIdentity) {
	t.Helper()
	assert.Equal(t, want.SigningCertPEM, got.SigningCertPEM)
	assert.Equal(t, want.SigningCertPEMs, got.SigningCertPEMs)
	require.NotNil(t, got.OverlapExpiresAt, "the overlap deadline stays")
	assert.True(t, want.OverlapExpiresAt.Equal(*got.OverlapExpiresAt))
	assert.Equal(t, want.ServerCertPEM, got.ServerCertPEM)
	assert.Equal(t, want.CACertPEM, got.CACertPEM)
}

func newReadmitServerCert(t *testing.T, certMgr *cert.Manager) string {
	t.Helper()
	issued, err := certMgr.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, ValidityDays: 30,
	})
	require.NoError(t, err)
	return string(issued.CertificatePEM)
}

// TestReadmit_AtStartRefusesInvalidSigningCertificate: a response certificate that
// fails the signing certificate check is stored in no field of the identity, and
// everything the steward trusted stays. The client certificate is still taken.
func TestReadmit_AtStartRefusesInvalidSigningCertificate(t *testing.T) {
	tests := []struct {
		name   string
		issue  func(t *testing.T, controller *readmitTestController) string
		reason string
	}{
		{"server certificate of the same CA", func(t *testing.T, controller *readmitTestController) string {
			return newReadmitServerCert(t, controller.certMgr)
		}, "ExtKeyUsageCodeSigning"},
		{"signing certificate of another CA", func(t *testing.T, _ *readmitTestController) string {
			return newSigningCert(t, newReadmitTestController(t, "issue").certMgr, "signing-foreign").pem()
		}, "chain"},
		{"expired signing certificate", func(t *testing.T, controller *readmitTestController) string {
			// The client certificate issuer is the one that lets a test set dates.
			issued, err := controller.certMgr.GenerateClientCertificate(&cert.ClientCertConfig{
				CommonName: "signing-expired", ValidityDays: 1,
				TemplateModifier: func(tpl *x509.Certificate) {
					tpl.KeyUsage = x509.KeyUsageDigitalSignature
					tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
					tpl.NotBefore = time.Now().Add(-2 * time.Hour)
					tpl.NotAfter = time.Now().Add(-time.Hour)
				},
			})
			require.NoError(t, err)
			return string(issued.CertificatePEM)
		}, "expired"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			controller := newReadmitTestController(t, "issue")
			before := oldSigningIdentity(newSigningCerts(t, controller.certMgr), "steward-q", "127.0.0.1:1",
				controller.caPEM, newReadmitServerCert(t, controller.certMgr))
			require.NoError(t, saveIdentity(dir, before))
			refused := tt.issue(t, controller)
			_, checkErr := client.CheckedSigningCertificate(refused, controller.caPEM)
			require.ErrorContains(t, checkErr, tt.reason, "the certificate is refused for the reason under test")
			controller.setSigningCert(refused)

			after := readmitUnreachable(t, controller, dir, &before)

			requireSameTrust(t, before, after)
			quoted, err := json.Marshal(refused)
			require.NoError(t, err)
			assert.NotContains(t, string(readIdentityBytes(t, dir)), strings.Trim(string(quoted), `"`), "stored in no field")
		})
	}
}

// TestReadmit_AtStartCertificateOnlyKeepsSigningTrust: a response that carries the
// client certificate alone leaves the stored signing certificates, their overlap
// deadline and the server certificate as they are, and the re-admitted process
// verifies commands with that set.
func TestReadmit_AtStartCertificateOnlyKeepsSigningTrust(t *testing.T) {
	h, certs := newSigningServer(t, "issue")
	h.controller.certOnly = true
	h.controller.setSigningCert(certs.current.pem())
	before := h.storedIdentity(t)

	h.connectReadmitted(t, before)

	after := h.storedIdentity(t)
	requireSameTrust(t, before, after)
	assert.Equal(t, before.TransportAddress, after.TransportAddress)
	assert.Equal(t, certDER(t, h.controller.issuedCert).Raw, h.newestClientCert(t).Raw, "the new client certificate is taken")
	assert.Equal(t, "completed", h.sendAdvertise(t, certs.old1, before.TransportAddress))
	assert.Equal(t, "completed", h.sendAdvertise(t, certs.old2, before.TransportAddress))
	assert.Equal(t, rejectionUnauthenticatedReason, h.sendAdvertise(t, certs.current, before.TransportAddress))
}

// TestReadmit_AtStartWithoutStoredIdentityStoresSigningCertificate: with no stored
// identity the valid signing certificate of the response is stored too.
func TestReadmit_AtStartWithoutStoredIdentityStoresSigningCertificate(t *testing.T) {
	controller := newReadmitTestController(t, "issue")
	signing := newSigningCert(t, controller.certMgr, "signing-current")
	controller.setSigningCert(signing.pem())

	after := readmitUnreachable(t, controller, t.TempDir(), nil)

	requireOnlySigningCert(t, after, signing)
	assert.Equal(t, certDER(t, signing.pem()).Raw, certDER(t, after.SigningCertPEM).Raw)
	assert.Equal(t, controller.stewardID, after.StewardID)
	assert.Equal(t, controller.transportAddress, after.TransportAddress)
}

// TestReadmit_AtStartWithoutStoredIdentityStoresNoRefusedCertificate: with nothing
// stored to keep, a refused signing certificate is still stored in no field, not
// as the server certificate either.
func TestReadmit_AtStartWithoutStoredIdentityStoresNoRefusedCertificate(t *testing.T) {
	controller := newReadmitTestController(t, "issue")
	controller.setSigningCert(newSigningCert(t, newReadmitTestController(t, "issue").certMgr, "signing-foreign").pem())

	after := readmitUnreachable(t, controller, t.TempDir(), nil)

	assert.Empty(t, after.SigningCertPEM)
	assert.Empty(t, after.SigningCertPEMs)
	assert.Empty(t, after.ServerCertPEM)
	assert.Equal(t, controller.caPEM, after.CACertPEM)
}

// newIntermediateCertManager is a certificate manager on an intermediate CA that
// root signs.
func newIntermediateCertManager(t *testing.T, root *cert.Manager, name string) *cert.Manager {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	issued, err := root.SignSubordinateCA(&key.PublicKey, &cert.SubordinateCAConfig{CommonName: name, Organization: "CFGMS Test", ValidityDays: 1})
	require.NoError(t, err)
	rootPEM, err := root.GetCACertificate()
	require.NoError(t, err)
	mgr, err := cert.NewManagerFromCAMaterial(&cert.ManagerConfig{StoragePath: t.TempDir()},
		issued.CertificatePEM, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), rootPEM)
	require.NoError(t, err)
	return mgr
}

// releasedRefreshResponse has the fields a steward released before signing_cert
// was read from a refresh response decodes. It is a fixed copy: that reader does
// not change with this repository.
type releasedRefreshResponse struct {
	ClientCert       string `json:"client_cert"`
	CACert           string `json:"ca_cert"`
	IssuerChain      string `json:"issuer_chain,omitempty"`
	ServerCert       string `json:"server_cert,omitempty"`
	TransportAddress string `json:"transport_address"`
	StewardID        string `json:"steward_id,omitempty"`
	TenantID         string `json:"tenant_id,omitempty"`
}

// TestReadmit_ResponseWithSigningIssuerChain: signing_cert carries the signing
// certificate followed by its own issuer chain. The controller's intermediate CA
// was rotated since, so another intermediate issues the client certificate.
func TestReadmit_ResponseWithSigningIssuerChain(t *testing.T) {
	controller := newReadmitTestController(t, "issue")
	root, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath: t.TempDir(),
		CAConfig:    &cert.CAConfig{Organization: "CFGMS Readmit Test Root", Country: "US", ValidityDays: 30, PathLength: 1, PathLengthSet: true},
	})
	require.NoError(t, err)
	rootPEM, err := root.GetCACertificate()
	require.NoError(t, err)
	signing := newSigningCert(t, newIntermediateCertManager(t, root, "previous intermediate"), "signing-current")
	require.NotEmpty(t, signing.cert.IssuerChainPEM)
	controller.certMgr, controller.caPEM = newIntermediateCertManager(t, root, "current intermediate"), string(rootPEM)
	controller.setSigningCert(signing.pem() + string(signing.cert.IssuerChainPEM))

	t.Run("this steward stores the leaf", func(t *testing.T) {
		requireOnlySigningCert(t, readmitUnreachable(t, controller, t.TempDir(), nil), signing)
	})

	t.Run("a steward of the current release still takes the response", func(t *testing.T) {
		csrKey, err := registration.GenerateStewardKeypair()
		require.NoError(t, err)
		csrPEM, err := registration.BuildRegistrationCSR(csrKey, "steward-released")
		require.NoError(t, err)
		body, err := json.Marshal(map[string]string{"csr_pem": csrPEM})
		require.NoError(t, err)
		httpResp, err := http.Post(controller.server.URL+"/refresh/complete", "application/json", bytes.NewReader(body))
		require.NoError(t, err)
		defer func() { _ = httpResp.Body.Close() }()
		require.Equal(t, http.StatusOK, httpResp.StatusCode)
		var resp releasedRefreshResponse
		require.NoError(t, json.NewDecoder(httpResp.Body).Decode(&resp))

		assert.Equal(t, controller.caPEM, resp.CACert)
		assert.Equal(t, controller.transportAddress, resp.TransportAddress)
		assert.Equal(t, controller.stewardID, resp.StewardID)
		assert.NotEmpty(t, resp.ClientCert)
		// It verifies commands with server_cert, which stays one certificate.
		verifier, err := signature.NewVerifier(&signature.VerifierConfig{CertificatePEM: []byte(resp.ServerCert)})
		require.NoError(t, err)
		sig, err := signing.signer.Sign([]byte("command"))
		require.NoError(t, err)
		require.NoError(t, verifier.Verify([]byte("command"), sig))
		_, rest := pem.Decode([]byte(resp.ServerCert))
		assert.Empty(t, strings.TrimSpace(string(rest)))
	})
}

// TestRegisterAndConnect_RejectedStoredIdentityReadmitsWithDeviceKey guards Issue
// #4532: a controller that refuses the stored identity sends the steward to
// re-admission with its device key, not to token registration.
func TestRegisterAndConnect_RejectedStoredIdentityReadmitsWithDeviceKey(t *testing.T) {
	controller := newReadmitTestController(t, "queue")
	f := newStoredIdentityFixture(t, "placeholder")
	f.pointAtRefusingController(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, err := registerAndConnect(ctx, "tok", controller.server.URL, trustSourceCompileBaked, "", newReadmitKeyStore(t), false, logging.NewLogger("error"))

	require.ErrorIs(t, err, registration.ErrRefreshPending)
	assert.Equal(t, 1, controller.completes, "re-admission was requested")
	assert.Zero(t, controller.registers.Load(), "a known device never re-registers with its token")
	id, loadErr := loadIdentity(f.certStoreDir)
	require.NoError(t, loadErr)
	assert.NotNil(t, id, "the stored identity is kept until a replacement is issued")
}

// TestRegisterAndConnect_UnknownDeviceRegistersWithToken guards Issue #4532: when
// the controller has no record of the device, the steward falls back to
// registering with its configured token.
func TestRegisterAndConnect_UnknownDeviceRegistersWithToken(t *testing.T) {
	controller := newReadmitTestController(t, "issue")
	controller.unknown = true
	f := newStoredIdentityFixture(t, "placeholder")
	f.pointAtRefusingController(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, err := registerAndConnect(ctx, "tok", controller.server.URL, trustSourceCompileBaked, "", newReadmitKeyStore(t), false, logging.NewLogger("error"))

	require.Error(t, err, "the test controller answers registration with 503")
	assert.Positive(t, controller.registers.Load(), "an unknown device registers with its token")
}

// TestRegisterAndConnect_ConflictReadmitsWithDeviceKey guards Issue #4532: a 409
// from registration (the controller already holds this device's record) routes to
// re-admission instead of being refused forever.
func TestRegisterAndConnect_ConflictReadmitsWithDeviceKey(t *testing.T) {
	controller := newReadmitTestController(t, "queue")
	controller.registerCode = http.StatusConflict
	dir := t.TempDir()
	prev := certStoreDirResolver
	certStoreDirResolver = func() string { return dir }
	t.Cleanup(func() { certStoreDirResolver = prev })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := registerAndConnect(ctx, "tok", controller.server.URL, trustSourceCompileBaked, "", newReadmitKeyStore(t), false, logging.NewLogger("error"))

	require.ErrorIs(t, err, registration.ErrRefreshPending)
	assert.Equal(t, int32(1), controller.registers.Load())
	assert.Equal(t, 1, controller.completes, "the 409 led to a re-admission request")
}

// TestRunSteward_RejectedReadmissionKeepsAsking guards Issue #4532: a refused
// re-admission no longer stops the connect loop; it asks again later.
func TestRunSteward_RejectedReadmissionKeepsAsking(t *testing.T) {
	t.Setenv("CFGMS_LOG_DIR", t.TempDir())
	saved := ControllerURL
	ControllerURL = "https://ctrl.test:4433"
	defer func() { ControllerURL = saved }()
	prevRetry := rejectedReadmissionRetry
	rejectedReadmissionRetry = 20 * time.Millisecond
	defer func() { rejectedReadmissionRetry = prevRetry }()

	var attempts atomic.Int32
	rejected := connectFuncT(func(context.Context, string, string, TrustSource, string, identity.KeyStore, bool, logging.Logger) (*client.TransportClient, error) {
		attempts.Add(1)
		return nil, fmt.Errorf("re-admission: %w", registration.ErrRefreshRejected)
	})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	require.NoError(t, runStewardInternal(ctx, "tok_test_rejected", "", "", rejected))
	assert.GreaterOrEqual(t, attempts.Load(), int32(2), "a rejected steward keeps asking")
}

// TestRunSteward_PendingReadmissionPollsShortly guards Issue #4669: while a
// re-admission is queued for operator approval the connect loop checks again at
// the short fixed poll interval — not the exponential backoff, whose first step
// alone (5s) exceeds this test's budget — and stops once the approval lands.
func TestRunSteward_PendingReadmissionPollsShortly(t *testing.T) {
	t.Setenv("CFGMS_LOG_DIR", t.TempDir())
	saved := ControllerURL
	ControllerURL = "https://ctrl.test:4433"
	defer func() { ControllerURL = saved }()
	prevPoll := pendingReadmissionPoll
	pendingReadmissionPoll = 20 * time.Millisecond
	defer func() { pendingReadmissionPoll = prevPoll }()

	var attempts atomic.Int32
	pending := connectFuncT(func(context.Context, string, string, TrustSource, string, identity.KeyStore, bool, logging.Logger) (*client.TransportClient, error) {
		attempts.Add(1)
		return nil, &registration.RefreshPendingError{PendingID: "pending-1"}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, runStewardInternal(ctx, "tok_test_pending", "", "", pending))
	assert.GreaterOrEqual(t, attempts.Load(), int32(5),
		"a pending re-admission is re-checked at the short poll interval, not after the exponential backoff")
}

// TestPendingReadmissionWait_Jittered guards Issue #4669: each pending poll is
// jittered within ±20% of the interval, so stewards re-admitting together spread
// their checks instead of polling in lockstep.
func TestPendingReadmissionWait_Jittered(t *testing.T) {
	const poll = 10 * time.Second
	seen := map[time.Duration]bool{}
	for i := 0; i < 200; i++ {
		w := pendingReadmissionWait(poll)
		require.GreaterOrEqual(t, w, poll*4/5)
		require.Less(t, w, poll*6/5)
		seen[w] = true
	}
	assert.Greater(t, len(seen), 1, "waits must vary")
}

// TestRegisterAndConnect_UnreachableForBudgetReadmits guards Issue #4532: a stored
// identity whose controller stays unreachable for the whole connect budget, while
// the controller's HTTPS side answers, leads to re-admission with the device key
// rather than an endless retry — and the stored identity is kept.
func TestRegisterAndConnect_UnreachableForBudgetReadmits(t *testing.T) {
	prevBudget := storedIdentityConnectBudget
	storedIdentityConnectBudget = 2 * time.Second
	defer func() { storedIdentityConnectBudget = prevBudget }()
	prevJitter := unreachableReadmitJitter
	unreachableReadmitJitter = 0
	defer func() { unreachableReadmitJitter = prevJitter }()

	controller := newReadmitTestController(t, "queue")
	f := newStoredIdentityFixture(t, "placeholder")
	f.setTransportAddress(t, f.refusedQUICAddr(t))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, err := registerAndConnect(ctx, "tok", controller.server.URL, trustSourceCompileBaked, "", newReadmitKeyStore(t), false, logging.NewLogger("error"))

	require.ErrorIs(t, err, registration.ErrRefreshPending)
	assert.Equal(t, 1, controller.completes)
	assert.Zero(t, controller.registers.Load())
	id, loadErr := loadIdentity(f.certStoreDir)
	require.NoError(t, loadErr)
	assert.NotNil(t, id, "the stored identity is kept while re-admission is pending")
}

// TestReadmissionPacer_PacesUnreachableReadmission guards the #4533 review: an
// unreachable control plane re-admits after a random initial delay and then at
// most once per interval — and the pace survives a restart (a new pacer reading
// the same directory), so a flapping host does not re-admit on every start.
func TestReadmissionPacer_PacesUnreachableReadmission(t *testing.T) {
	prevInterval, prevJitter := unreachableReadmitInterval, unreachableReadmitJitter
	unreachableReadmitInterval, unreachableReadmitJitter = time.Hour, 30*time.Minute
	defer func() { unreachableReadmitInterval, unreachableReadmitJitter = prevInterval, prevJitter }()

	dir := t.TempDir()
	start := time.Now()
	assert.False(t, (&readmissionPacer{}).due(dir, start), "the first call only schedules")
	assert.True(t, (&readmissionPacer{}).due(dir, start.Add(30*time.Minute)), "due once the initial jitter (< 30m) has passed, across a restart")
	assert.False(t, (&readmissionPacer{}).due(dir, start.Add(31*time.Minute)), "a restart does not reset the interval")
	assert.False(t, (&readmissionPacer{}).due(dir, start.Add(89*time.Minute)), "the interval is at least an hour after the last attempt")
	assert.True(t, (&readmissionPacer{}).due(dir, start.Add(2*time.Hour+time.Minute)), "due again after interval plus jitter")
}

// TestRegisterAndConnect_OpenRequestIsCollectedUnpaced guards the #4533 review:
// pacing limits new requests, not collection — with a request already filed the
// steward claims it on the normal cadence even while the pacer says not yet.
func TestRegisterAndConnect_OpenRequestIsCollectedUnpaced(t *testing.T) {
	prevBudget := storedIdentityConnectBudget
	storedIdentityConnectBudget = 2 * time.Second
	defer func() { storedIdentityConnectBudget = prevBudget }()

	controller := newReadmitTestController(t, "queue")
	f := newStoredIdentityFixture(t, "placeholder")
	f.setTransportAddress(t, f.refusedQUICAddr(t))
	saveReadmitPace(f.certStoreDir, time.Now().Add(time.Hour))
	require.NoError(t, saveRefreshPendingState(f.certStoreDir, PendingState{PendingID: "refresh-pending-1", ClientKeyPEM: "unused"}))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, err := registerAndConnect(ctx, "tok", controller.server.URL, trustSourceCompileBaked, "", newReadmitKeyStore(t), false, logging.NewLogger("error"))

	require.Error(t, err)
	assert.Equal(t, []string{"refresh-pending-1"}, controller.claims, "the open request is collected despite the pacer")
	assert.Zero(t, controller.completes, "no new request is filed")
}

// TestRegisterAndConnect_UnreachablePacedReturnsWithoutReadmitting verifies that
// while the pacer says not yet, an unreachable stored identity is retried without
// contacting the re-admission endpoint.
func TestRegisterAndConnect_UnreachablePacedReturnsWithoutReadmitting(t *testing.T) {
	prevBudget := storedIdentityConnectBudget
	storedIdentityConnectBudget = 2 * time.Second
	defer func() { storedIdentityConnectBudget = prevBudget }()
	controller := newReadmitTestController(t, "queue")
	f := newStoredIdentityFixture(t, "placeholder")
	f.setTransportAddress(t, f.refusedQUICAddr(t))
	saveReadmitPace(f.certStoreDir, time.Now().Add(time.Hour))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, err := registerAndConnect(ctx, "tok", controller.server.URL, trustSourceCompileBaked, "", newReadmitKeyStore(t), false, logging.NewLogger("error"))

	require.ErrorIs(t, err, errStoredIdentityUnreachable)
	assert.Zero(t, controller.completes, "no re-admission before the pacer allows it")
}

// TestReadmissionPacer_DistrustsImplausiblePaceFile guards the #4533 review: the
// pace file is unauthenticated local state, so a far-future or corrupt value must
// not stall re-admission — it is treated as absent and a fresh delay is drawn.
func TestReadmissionPacer_DistrustsImplausiblePaceFile(t *testing.T) {
	prevInterval, prevJitter := unreachableReadmitInterval, unreachableReadmitJitter
	unreachableReadmitInterval, unreachableReadmitJitter = time.Hour, 0
	defer func() { unreachableReadmitInterval, unreachableReadmitJitter = prevInterval, prevJitter }()

	now := time.Now()
	t.Run("far future", func(t *testing.T) {
		dir := t.TempDir()
		saveReadmitPace(dir, time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC))
		assert.True(t, (&readmissionPacer{}).due(dir, now), "an implausible schedule is redrawn (no jitter: due at once)")
	})
	t.Run("corrupt", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, readmitPaceFileName), []byte("{not json"), 0600))
		assert.True(t, (&readmissionPacer{}).due(dir, now), "a corrupt file is treated as absent")
	})
	t.Run("plausible future is honoured", func(t *testing.T) {
		dir := t.TempDir()
		saveReadmitPace(dir, now.Add(30*time.Minute))
		assert.False(t, (&readmissionPacer{}).due(dir, now))
	})
	t.Run("cleared on connect", func(t *testing.T) {
		dir := t.TempDir()
		saveReadmitPace(dir, now.Add(30*time.Minute))
		clearReadmitPace(dir)
		_, ok := loadReadmitPace(dir)
		assert.False(t, ok)
	})
}

// TestRunSteward_TrustDowngradeRaisesAlarmAndDoesNotRetry: a trust downgrade
// found by a connect attempt refuses to connect and raises the tamper latch
// instead of being retried silently (Issue #5663, replacing the hourly retry of
// Issue #4532). The steward stays alive.
func TestRunSteward_TrustDowngradeRaisesAlarmAndDoesNotRetry(t *testing.T) {
	t.Setenv("CFGMS_LOG_DIR", t.TempDir())
	saved := ControllerURL
	ControllerURL = "https://ctrl.test:4433"
	defer func() { ControllerURL = saved }()
	prevStore := certStoreDirResolver
	storeDir := t.TempDir()
	certStoreDirResolver = func() string { return storeDir }
	defer func() { certStoreDirResolver = prevStore }()
	prevRetry := rejectedReadmissionRetry
	rejectedReadmissionRetry = 20 * time.Millisecond
	defer func() { rejectedReadmissionRetry = prevRetry }()

	var attempts atomic.Int32
	downgraded := connectFuncT(func(context.Context, string, string, TrustSource, string, identity.KeyStore, bool, logging.Logger) (*client.TransportClient, error) {
		attempts.Add(1)
		return nil, checkTrustDowngrade(trustSourceTOFU, "", &StewardIdentity{TrustMode: "install-pinned"})
	})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	require.NoError(t, runStewardInternal(ctx, "tok_test_downgrade", "", "", downgraded))
	assert.Equal(t, int32(1), attempts.Load(), "a trust downgrade is not retried")
	assert.FileExists(t, filepath.Join(storeDir, tamperLatchFileName), "the alarm latches")
}

// TestClearReadmissionState_DropsPaceAndFiledRequest: once connected, neither a
// pacing schedule nor a filed request carries over (lab finding on Issue #4532 —
// an approval re-registered the record and the stored identity reconnected first).
func TestClearReadmissionState_DropsPaceAndFiledRequest(t *testing.T) {
	dir := t.TempDir()
	saveReadmitPace(dir, time.Now().Add(30*time.Minute))
	require.NoError(t, saveRefreshPendingState(dir, PendingState{PendingID: "refresh-1", ClientKeyPEM: "k"}))

	clearReadmissionState(dir)

	_, ok := loadReadmitPace(dir)
	assert.False(t, ok)
	assert.False(t, hasOpenReadmission(dir))
}

// TestRunSteward_BannedIdentityIsRefusedOutrightAndRetriesSlowly guards Issue #5667:
// a banned (revoked) identity is refused at the challenge, so nothing is submitted
// to the refresh queue and no registration is attempted, and the steward keeps
// asking at the slow rejected-readmission interval rather than in a hot loop.
func TestRunSteward_BannedIdentityIsRefusedOutrightAndRetriesSlowly(t *testing.T) {
	t.Setenv("CFGMS_LOG_DIR", t.TempDir())
	saved := ControllerURL
	ControllerURL = "https://ctrl.test:4433"
	defer func() { ControllerURL = saved }()
	prevRetry := rejectedReadmissionRetry
	rejectedReadmissionRetry = 200 * time.Millisecond
	defer func() { rejectedReadmissionRetry = prevRetry }()

	controller := newReadmitTestController(t, "issue")
	controller.revoked = true
	id := &StewardIdentity{StewardID: "steward-banned", TenantID: "tenant-b", TransportAddress: "127.0.0.1:1", ServerCertPEM: "server"}
	ks := newReadmitKeyStore(t)
	dir := t.TempDir()

	var attempts atomic.Int32
	banned := connectFuncT(func(context.Context, string, string, TrustSource, string, identity.KeyStore, bool, logging.Logger) (*client.TransportClient, error) {
		attempts.Add(1)
		return nil, fmt.Errorf("re-admission: %w", readmit(t, controller, dir, id, ks))
	})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	require.NoError(t, runStewardInternal(ctx, "tok_test_banned", "", "", banned))

	got := attempts.Load()
	assert.GreaterOrEqual(t, got, int32(2), "a banned steward keeps asking")
	assert.LessOrEqual(t, got, int32(8), "at the slow interval, never a hot loop")
	controller.mu.Lock()
	defer controller.mu.Unlock()
	assert.Zero(t, controller.completes, "nothing is submitted to the refresh queue")
	assert.Empty(t, controller.claims)
	assert.Nil(t, controller.pendingCSR)
	assert.Zero(t, controller.registers.Load(), "a banned steward does not register as a new device")
}
