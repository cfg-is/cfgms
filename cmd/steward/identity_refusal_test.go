// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"context"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/steward/client"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

const identityRefusedCode = "identity.refused"

// rejectionUnauthenticatedReason is the reason a steward reports for a command
// it cannot verify.
const rejectionUnauthenticatedReason = "unauthenticated"

func (h *lifecycleHarness) completes() int {
	h.controller.mu.Lock()
	defer h.controller.mu.Unlock()
	return h.controller.completes
}

func (h *lifecycleHarness) runRefusalLifecycle(t *testing.T, rejectedRetry, pendingPoll time.Duration) {
	t.Helper()
	lc := h.lifecycle(t)
	// Certificate renewal must not fire: only the refusal path is under test.
	lc.renewWindow = func(time.Duration) time.Duration { return time.Second }
	lc.rejectedRetry = rejectedRetry
	lc.pendingPoll = pendingPoll
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { lc.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	// No wait for Run to register its handler: a refusal that lands first stays
	// outstanding, and SetIdentityRejectedHandler replays it on registration.
}

// A mid-session revocation triggers one re-admission cycle: the request lands in
// the controller's refresh queue, and once an operator approves it the SAME
// client is connected again with the new certificate — no restart.
func TestIdentityLifecycle_RevokedMidSessionReadmitsInProcess(t *testing.T) {
	h := newLifecycleHarnessMode(t, "queue", time.Minute, time.Hour, 3*time.Hour)
	tcBefore := h.tc
	original := h.newestClientSerial(t)
	h.runRefusalLifecycle(t, time.Hour, 100*time.Millisecond)

	require.NoError(t, h.controller.certMgr.Revoke(original))

	require.Eventually(t, func() bool {
		h.controller.mu.Lock()
		defer h.controller.mu.Unlock()
		return h.controller.pendingCSR != nil
	}, 20*time.Second, 50*time.Millisecond, "a refresh request appears in the pending queue")
	assert.Contains(t, reasonCodes(h.tc), identityRefusedCode, "the refusal reason is reported while waiting")
	assert.False(t, h.tc.ControlStreamConnected(), "a revoked steward stays out until approved")

	h.controller.approve()

	require.Eventually(t, func() bool {
		return h.newestClientSerial(t) != original && h.tc.ControlStreamConnected()
	}, 30*time.Second, 100*time.Millisecond, "the steward is connected again in the same process")
	assert.Same(t, tcBefore, h.tc)
	require.Eventually(t, func() bool { return len(reasonCodes(h.tc)) == 0 }, 10*time.Second, 50*time.Millisecond,
		"approval clears the reason")
	assert.Equal(t, 1, h.completes(), "one re-admission request for the whole episode")
}

// A refused re-admission keeps the steward alive and asking at the slow interval,
// with the reason set; once the controller relents the reason clears.
func TestIdentityLifecycle_RefusedReadmissionRetriesSlowlyThenRecovers(t *testing.T) {
	h := newLifecycleHarnessMode(t, "reject", time.Minute, time.Hour, 3*time.Hour)
	original := h.newestClientSerial(t)
	const retry = 700 * time.Millisecond
	h.runRefusalLifecycle(t, retry, 100*time.Millisecond)

	require.NoError(t, h.controller.certMgr.Revoke(original))

	require.Eventually(t, func() bool { return h.completes() >= 1 }, 20*time.Second, 20*time.Millisecond)
	assert.Contains(t, reasonCodes(h.tc), identityRefusedCode)

	// Slow retry, never a hot loop: well under one request per 100ms.
	start, startN := time.Now(), h.completes()
	time.Sleep(2 * time.Second)
	n := h.completes() - startN
	elapsed := time.Since(start)
	assert.GreaterOrEqual(t, n, 1, "the steward keeps asking")
	assert.LessOrEqual(t, n, int(elapsed/retry)+1, "retries are paced by the rejected interval")
	assert.Contains(t, reasonCodes(h.tc), identityRefusedCode, "the reason holds while refused")

	h.controller.setCompleteMode("issue")
	require.Eventually(t, func() bool {
		return h.newestClientSerial(t) != original && h.tc.ControlStreamConnected()
	}, 30*time.Second, 100*time.Millisecond, "recovers without a restart once the controller approves")
	require.Eventually(t, func() bool { return len(reasonCodes(h.tc)) == 0 }, 10*time.Second, 50*time.Millisecond)
}

// signingCert is a signing certificate of the harness CA with its signer.
type signingCert struct {
	cert   *cert.Certificate
	signer signature.Signer
}

func (s signingCert) pem() string { return string(s.cert.CertificatePEM) }

func newSigningCert(t *testing.T, certMgr *cert.Manager, name string) signingCert {
	t.Helper()
	issued, err := certMgr.GenerateSigningCertificate(&cert.SigningCertConfig{CommonName: name, ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	signer, err := signature.NewSigner(&signature.SignerConfig{PrivateKeyPEM: issued.PrivateKeyPEM, CertificatePEM: issued.CertificatePEM})
	require.NoError(t, err)
	return signingCert{cert: issued, signer: signer}
}

// signingCerts are first (the one of the first registration), old1 and old2
// (the steward's trust set) and current (the one the controller signs with now).
type signingCerts struct{ first, old1, old2, current signingCert }

func newSigningCerts(t *testing.T, certMgr *cert.Manager) signingCerts {
	t.Helper()
	return signingCerts{
		first:   newSigningCert(t, certMgr, "signing-first"),
		old1:    newSigningCert(t, certMgr, "signing-old-1"),
		old2:    newSigningCert(t, certMgr, "signing-old-2"),
		current: newSigningCert(t, certMgr, "signing-current"),
	}
}

// oldSigningIdentity is a stored identity that trusts only the old signing
// certificates, with an open overlap deadline.
func oldSigningIdentity(certs signingCerts, stewardID, address, caPEM, serverCertPEM string) StewardIdentity {
	overlap := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	return StewardIdentity{
		StewardID:        stewardID,
		TenantID:         lifecycleTenant,
		TransportAddress: address,
		CACertPEM:        caPEM,
		ServerCertPEM:    serverCertPEM,
		SigningCertPEM:   certs.first.pem(),
		SigningCertPEMs:  []string{certs.old1.pem(), certs.old2.pem()},
		OverlapExpiresAt: &overlap,
	}
}

// newSigningServer starts the harness's controller and stores, without
// connecting, a steward identity from oldSigningIdentity and its client
// certificate, valid for an hour.
func newSigningServer(t *testing.T, completeMode string) (*lifecycleHarness, signingCerts) {
	t.Helper()
	window := storedIdentityAdmissionWindow
	storedIdentityAdmissionWindow = time.Second
	t.Cleanup(func() { storedIdentityAdmissionWindow = window })

	h, address, serverCertPEM := newLifecycleServer(t, completeMode, 3*time.Hour)
	certs := newSigningCerts(t, h.controller.certMgr)
	bundle := lifecycleBundle(t, h.controller, h.ks, address, serverCertPEM, time.Minute, time.Hour)
	require.NotNil(t, buildClientCertManagerAtPath(h.dir, bundle.ClientCert, bundle.ClientKey, "", logging.NewLogger("error")))
	// The controller keys a connection on the certificate's common name, which
	// here is the device ID, so commands and events use it as the steward ID.
	require.NoError(t, saveIdentity(h.dir, oldSigningIdentity(certs, h.ks.DeviceID(), address, bundle.CACert, serverCertPEM)))
	return h, certs
}

// connectStored starts the steward from its stored identity.
func (h *lifecycleHarness) connectStored(t *testing.T) {
	t.Helper()
	h.connect(t, func(ctx context.Context, cancel context.CancelFunc) (*client.TransportClient, error) {
		return connectWithin(lifecycleConnectBound, cancel, func() (*client.TransportClient, error) {
			return tryReconnectWithStoredIdentity(ctx, h.dir, "tok", "", trustSourceCompileBaked,
				stewardconfig.StewardConfig{}, false, logging.NewLogger("error"))
		})
	})
}

// newSigningHarness connects a steward from the stored identity of
// newSigningServer.
func newSigningHarness(t *testing.T, completeMode string) (*lifecycleHarness, signingCerts) {
	t.Helper()
	h, certs := newSigningServer(t, completeMode)
	h.connectStored(t)
	require.Eventually(t, func() bool { return len(h.endpoint.fetchSerials()) == 1 },
		20*time.Second, 20*time.Millisecond, "the on-connect fetch has happened")
	return h, certs
}

// sendAdvertise sends an advertise_transport_address command signed by signer and
// returns what the steward reported: "completed" or its refusal reason. An
// address other than the dialled one is written to the stored identity when the
// command runs.
func (h *lifecycleHarness) sendAdvertise(t *testing.T, signer signingCert, address string) string {
	t.Helper()
	cmd := &cpTypes.Command{
		ID: uuid.NewString(), Type: cpTypes.CommandAdvertiseTransportAddress,
		StewardID: h.tc.GetStewardID(), TenantID: lifecycleTenant, Timestamp: time.Now(),
		Params: map[string]interface{}{cpTypes.ParamTransportAddress: address},
	}
	signed, err := cpTypes.SignCommand(cmd, signer.signer)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return h.server.SendCommand(context.Background(), signed) == nil },
		20*time.Second, 50*time.Millisecond, "the command is delivered")
	require.Eventually(t, func() bool { return h.endpoint.commandOutcome(cmd.ID) != "" },
		20*time.Second, 20*time.Millisecond, "the steward reports the command")
	return h.endpoint.commandOutcome(cmd.ID)
}

func (h *lifecycleHarness) storedIdentity(t *testing.T) StewardIdentity {
	t.Helper()
	id, err := loadIdentity(h.dir)
	require.NoError(t, err)
	require.NotNil(t, id)
	return *id
}

// revokeAndQueue runs the lifecycle, revokes the client certificate and waits for
// the queued re-admission request. It returns the revoked serial.
func (h *lifecycleHarness) revokeAndQueue(t *testing.T) string {
	t.Helper()
	h.runRefusalLifecycle(t, time.Hour, 100*time.Millisecond)
	return h.revokeAndAwaitRequest(t)
}

// revokeAndAwaitRequest is revokeAndQueue for a lifecycle that already runs.
func (h *lifecycleHarness) revokeAndAwaitRequest(t *testing.T) string {
	t.Helper()
	original := h.newestClientSerial(t)
	require.NoError(t, h.controller.certMgr.Revoke(original))
	require.Eventually(t, func() bool {
		h.controller.mu.Lock()
		defer h.controller.mu.Unlock()
		return h.controller.pendingCSR != nil
	}, 20*time.Second, 50*time.Millisecond, "a refresh request appears in the pending queue")
	return original
}

// approveAndReconnect approves the request and waits until the steward is
// connected on its new client certificate. It returns that serial.
func (h *lifecycleHarness) approveAndReconnect(t *testing.T, original string) string {
	t.Helper()
	// The certificate store ranks client certificates by NotBefore in whole
	// seconds, and the controller sets it one second back.
	notBefore := h.newestClientCert(t).NotBefore
	require.Eventually(t, func() bool { return time.Now().Add(-time.Second).Truncate(time.Second).After(notBefore) },
		10*time.Second, 50*time.Millisecond, "the replacement ranks as the newer client certificate")
	h.controller.approve()
	require.Eventually(t, func() bool {
		serial := h.newestClientSerial(t)
		s := h.presentedSerials()
		return serial != original && s[len(s)-1] == serial && h.tc.ControlStreamConnected() && len(reasonCodes(h.tc)) == 0
	}, 30*time.Second, 100*time.Millisecond, "the steward is connected again on a new client certificate")
	return h.newestClientSerial(t)
}

func certDER(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	parsed, err := cert.ParseCertificateFromPEM([]byte(certPEM))
	require.NoError(t, err)
	return parsed
}

func requireOnlySigningCert(t *testing.T, id StewardIdentity, want signingCert) {
	t.Helper()
	require.Len(t, id.SigningCertPEMs, 1)
	assert.Equal(t, certDER(t, want.pem()).Raw, certDER(t, id.SigningCertPEMs[0]).Raw)
	assert.Nil(t, id.OverlapExpiresAt, "the overlap deadline is cleared")
	if id.SigningCertPEM != "" {
		assert.Equal(t, certDER(t, want.pem()).Raw, certDER(t, id.SigningCertPEM).Raw, "no older certificate stays in the single field")
	}
}

// An approved re-admission replaces the signing certificates of the running
// client, on disk and in memory.
func TestIdentityLifecycle_ReadmissionReplacesSigningCertificates(t *testing.T) {
	h, certs := newSigningHarness(t, "queue")
	h.controller.setSigningCert(certs.current.pem())
	tcBefore := h.tc
	before := h.storedIdentity(t)
	const elsewhere = "elsewhere.example:4433"

	require.Equal(t, "completed", h.sendAdvertise(t, certs.old2, before.TransportAddress))
	require.Equal(t, rejectionUnauthenticatedReason, h.sendAdvertise(t, certs.current, elsewhere))
	require.Equal(t, string(h.idBefore), string(readIdentityBytes(t, h.dir)), "the refused command did not run")

	h.approveAndReconnect(t, h.revokeAndQueue(t))
	assert.Same(t, tcBefore, h.tc)

	after := h.storedIdentity(t)
	requireOnlySigningCert(t, after, certs.current)
	assert.Equal(t, before.CACertPEM, after.CACertPEM)
	assert.Equal(t, before.ServerCertPEM, after.ServerCertPEM)
	assert.Equal(t, before.TransportAddress, after.TransportAddress)
	assert.Equal(t, before.StewardID, after.StewardID)
	assert.Equal(t, before.TenantID, after.TenantID)

	assert.Equal(t, "completed", h.sendAdvertise(t, certs.current, before.TransportAddress))
	for _, old := range []signingCert{certs.old1, certs.old2, certs.first} {
		assert.Equal(t, rejectionUnauthenticatedReason, h.sendAdvertise(t, old, elsewhere))
	}
	assert.Equal(t, before.TransportAddress, h.storedIdentity(t).TransportAddress, "no refused command ran")
}

// After the re-admission the steward fetches its configuration on the new client
// certificate without being asked, and applies it.
func TestIdentityLifecycle_ReadmissionFetchesConfiguration(t *testing.T) {
	h, certs := newSigningHarness(t, "queue")
	h.controller.setSigningCert(certs.current.pem())
	original := h.revokeAndQueue(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _, err := h.tc.GetConfiguration(ctx, nil)
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "a fetch on the revoked certificate is refused: %v", err)
	require.Contains(t, h.endpoint.refusedSerials(), original)

	version := h.endpoint.serveConfig(t, certs.current.signer)
	fetched := len(h.endpoint.fetchSerials())
	require.Empty(t, h.endpoint.appliedVersions())

	renewed := h.approveAndReconnect(t, original)

	require.Eventually(t, func() bool { return len(h.endpoint.appliedVersions()) > 0 },
		20*time.Second, 50*time.Millisecond, "the configuration is verified and applied")
	require.Never(t, func() bool { return len(h.endpoint.fetchSerials()) > fetched+1 },
		2*time.Second, 50*time.Millisecond, "one fetch only")
	assert.Equal(t, []string{renewed}, h.endpoint.fetchSerials()[fetched:], "fetched on the new client certificate")
	assert.Equal(t, []string{version}, h.endpoint.appliedVersions())
}

// The first fetch on the new data connection reaches the controller and is never
// answered: the steward fetches again and applies the configuration.
func TestIdentityLifecycle_UnansweredReadmissionFetchIsRepeated(t *testing.T) {
	h, certs := newSigningHarness(t, "queue")
	h.controller.setSigningCert(certs.current.pem())
	original := h.revokeAndQueue(t)
	version := h.endpoint.serveConfig(t, certs.current.signer)
	fetched := len(h.endpoint.fetchSerials())
	h.endpoint.leaveNextUnanswered()

	renewed := h.approveAndReconnect(t, original)

	require.Eventually(t, func() bool { return h.endpoint.unansweredLeft() == 0 },
		20*time.Second, 50*time.Millisecond, "the first fetch reaches the controller")
	require.Eventually(t, func() bool { return len(h.endpoint.appliedVersions()) > 0 },
		40*time.Second, 50*time.Millisecond, "the configuration is fetched again and applied")
	assert.Equal(t, []string{renewed}, h.endpoint.fetchSerials()[fetched:], "fetched on the new client certificate")
	assert.Equal(t, []string{version}, h.endpoint.appliedVersions())
}

// The operator can repeat the re-admission when its signing replacement was
// refused: a second one with the right certificate replaces the signing
// certificates and renews the data connection again.
func TestIdentityLifecycle_RepeatedReadmissionReplacesSigningCertificates(t *testing.T) {
	h, certs := newSigningHarness(t, "queue")
	version := h.endpoint.serveConfig(t, certs.current.signer)
	h.controller.setSigningCert(newSigningCert(t, newReadmitTestController(t, "issue").certMgr, "signing-foreign").pem())
	address := h.storedIdentity(t).TransportAddress
	fetched := len(h.endpoint.fetchSerials())

	first := h.approveAndReconnect(t, h.revokeAndQueue(t))
	require.Eventually(t, func() bool { return len(h.endpoint.fetchSerials()) > fetched },
		20*time.Second, 50*time.Millisecond, "the first re-admission fetches the configuration")
	require.Equal(t, string(h.idBefore), string(readIdentityBytes(t, h.dir)), "the foreign certificate is refused")
	require.Equal(t, rejectionUnauthenticatedReason, h.sendAdvertise(t, certs.current, address))

	h.controller.setSigningCert(certs.current.pem())
	require.Equal(t, first, h.revokeAndAwaitRequest(t))
	require.Empty(t, h.endpoint.appliedVersions(), "a configuration signed by an untrusted certificate is not applied")
	second := h.approveAndReconnect(t, first)

	requireOnlySigningCert(t, h.storedIdentity(t), certs.current)
	assert.Equal(t, "completed", h.sendAdvertise(t, certs.current, address))
	assert.Equal(t, rejectionUnauthenticatedReason, h.sendAdvertise(t, certs.old2, address))
	require.Eventually(t, func() bool { return len(h.endpoint.appliedVersions()) > 0 },
		20*time.Second, 50*time.Millisecond, "the configuration is verified and applied")
	assert.Equal(t, []string{version}, h.endpoint.appliedVersions())
	assert.Equal(t, []string{first, second}, h.endpoint.fetchSerials()[fetched:], "each re-admission fetches on its own client certificate")
	assert.Equal(t, 2, h.completes(), "one request for each revocation")
}

// A certificate-only response replaces the client certificate and nothing of the
// signing trust; a full response replaces that too.
func TestIdentityLifecycle_CertificateOnlyReadmissionKeepsSigningCertificates(t *testing.T) {
	t.Run("certificate only", func(t *testing.T) {
		h, certs := newSigningHarness(t, "queue")
		h.controller.certOnly = true
		h.controller.setSigningCert(certs.current.pem())
		require.NotContains(t, h.storedIdentity(t).SigningCertPEMs, certs.first.pem())

		h.approveAndReconnect(t, h.revokeAndQueue(t))

		assert.Equal(t, string(h.idBefore), string(readIdentityBytes(t, h.dir)))
		assert.Equal(t, "completed", h.sendAdvertise(t, certs.old1, h.storedIdentity(t).TransportAddress))
	})
	t.Run("full response", func(t *testing.T) {
		h, certs := newSigningHarness(t, "queue")
		h.controller.setSigningCert(certs.current.pem())

		h.approveAndReconnect(t, h.revokeAndQueue(t))

		requireOnlySigningCert(t, h.storedIdentity(t), certs.current)
	})
}

// A signing replacement that fails still leaves the steward connected on its new
// client certificate, with the previous signing set complete.
func TestIdentityLifecycle_FailedSigningReplacementStillReconnects(t *testing.T) {
	t.Run("certificate of another CA", func(t *testing.T) {
		h, certs := newSigningHarness(t, "queue")
		other := newReadmitTestController(t, "issue")
		h.controller.setSigningCert(newSigningCert(t, other.certMgr, "signing-foreign").pem())
		address := h.storedIdentity(t).TransportAddress

		h.approveAndReconnect(t, h.revokeAndQueue(t))

		assert.Equal(t, string(h.idBefore), string(readIdentityBytes(t, h.dir)))
		assert.Equal(t, "completed", h.sendAdvertise(t, certs.old1, address))
		assert.Equal(t, "completed", h.sendAdvertise(t, certs.old2, address))
	})
	t.Run("identity cannot be persisted", func(t *testing.T) {
		h, certs := newSigningHarness(t, "queue")
		h.controller.setSigningCert(certs.current.pem())
		address := h.storedIdentity(t).TransportAddress
		path := filepath.Join(h.dir, identityFileName)
		aside := filepath.Join(h.dir, "identity-aside")
		// The claim is answered after the steward has read its identity and
		// before it persists the new signing set. A directory in the file's place
		// fails that persist, for root too.
		h.controller.beforeApprovedClaim = func() {
			assert.NoError(t, os.Rename(path, aside))
			assert.NoError(t, os.Mkdir(path, 0700))
		}

		h.approveAndReconnect(t, h.revokeAndQueue(t))

		info, err := os.Stat(path)
		require.NoError(t, err)
		require.True(t, info.IsDir(), "the persist had nothing to write over")
		require.NoError(t, os.Remove(path))
		require.NoError(t, os.Rename(aside, path))
		assert.Equal(t, string(h.idBefore), string(readIdentityBytes(t, h.dir)))
		assert.Equal(t, "completed", h.sendAdvertise(t, certs.old1, address), "the previous set is still in force")
		assert.Equal(t, "completed", h.sendAdvertise(t, certs.old2, address))
		assert.Equal(t, rejectionUnauthenticatedReason, h.sendAdvertise(t, certs.current, address))
	})
}
