// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Tests for replacing the signing certificates after an approved re-admission,
// and for the reconnect and configuration fetch that follow.
package client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	dataplaneInterfaces "github.com/cfgis/cfgms/pkg/dataplane/interfaces"
	grpcDP "github.com/cfgis/cfgms/pkg/dataplane/providers/grpc"
)

// replaceRoot is a root whose key the test holds, so it can issue the expired
// certificates the CA helper refuses to create.
type replaceRoot struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
	pem  []byte
}

func newReplaceRoot(t *testing.T) *replaceRoot {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "replace-test-root"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &replaceRoot{cert: parsed, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (r *replaceRoot) issue(t *testing.T, serial int64, notAfter time.Time, usage x509.ExtKeyUsage) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: fmt.Sprintf("replace-test-%d", serial)},
		NotBefore:    time.Now().Add(-3 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, r.cert, &key.PublicKey, r.key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// requireChainsTo proves certPEM was issued by r, judged at a time it was valid.
func (r *replaceRoot) requireChainsTo(t *testing.T, certPEM string, usage x509.ExtKeyUsage) {
	t.Helper()
	leaf, err := cfgcert.ParseCertificateFromPEM([]byte(certPEM))
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(r.cert)
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: leaf.NotAfter.Add(-time.Minute),
		KeyUsages:   []x509.ExtKeyUsage{usage},
	})
	require.NoError(t, err)
}

// refusedSigningCerts lists bundles that are no signing certificate for a
// steward that pins r, with the error text each one gives.
func (r *replaceRoot) refusedSigningCerts(t *testing.T) []refusedSigningCert {
	t.Helper()
	other := newReplaceRoot(t)
	later := time.Now().Add(time.Hour)
	expired := r.issue(t, 10, time.Now().Add(-time.Hour), x509.ExtKeyUsageCodeSigning)
	r.requireChainsTo(t, expired, x509.ExtKeyUsageCodeSigning)
	wrongUsage := r.issue(t, 11, later, x509.ExtKeyUsageClientAuth)
	r.requireChainsTo(t, wrongUsage, x509.ExtKeyUsageClientAuth)
	foreign := other.issue(t, 12, later, x509.ExtKeyUsageCodeSigning)
	other.requireChainsTo(t, foreign, x509.ExtKeyUsageCodeSigning)
	return []refusedSigningCert{
		{name: "expired", bundle: expired, want: "pushed cert is expired"},
		{name: "no_code_signing_usage", bundle: wrongUsage, want: "cert missing ExtKeyUsageCodeSigning"},
		{name: "another_ca", bundle: foreign, want: "does not chain to the pinned controller CA"},
		{name: "garbage", bundle: "not a certificate", want: "parse cert"},
		{name: "empty", bundle: "", want: "parse cert"},
	}
}

type refusedSigningCert struct{ name, bundle, want string }

// newSigningChain returns a signing certificate, the intermediate CA that
// issued it, and the root of that CA.
func newSigningChain(t *testing.T) (leafPEM, intermediatePEM, rootPEM string) {
	t.Helper()
	root, err := cfgcert.NewCA(&cfgcert.CAConfig{Organization: "R", Country: "US", ValidityDays: 30, KeySize: 2048, PathLength: 1, PathLengthSet: true})
	require.NoError(t, err)
	require.NoError(t, root.Initialize(nil))
	rootCert, err := root.GetCACertificate()
	require.NoError(t, err)
	subKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	sub, err := root.SignSubordinateCA(&subKey.PublicKey, &cfgcert.SubordinateCAConfig{CommonName: "Int", Organization: "R", ValidityDays: 10, PathLength: 0})
	require.NoError(t, err)
	subKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(subKey)})
	inter, err := cfgcert.NewCA(&cfgcert.CAConfig{Organization: "I", ValidityDays: 1})
	require.NoError(t, err)
	require.NoError(t, inter.ImportSubordinateCA(sub.CertificatePEM, subKeyPEM, rootCert))
	leaf, err := inter.GenerateSigningCertificate(&cfgcert.SigningCertConfig{CommonName: "s", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	return string(leaf.CertificatePEM), string(sub.CertificatePEM), string(rootCert)
}

type storedTrust struct {
	PEMs    []string   `json:"pems"`
	Overlap *time.Time `json:"overlap"`
}

func persistTrustTo(path string) func([]string, *time.Time) error {
	return func(pems []string, overlap *time.Time) error {
		data, err := json.Marshal(storedTrust{PEMs: pems, Overlap: overlap})
		if err != nil {
			return err
		}
		return os.WriteFile(path, data, 0o600)
	}
}

func readStoredTrust(t *testing.T, path string) storedTrust {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 - test temp dir
	require.NoError(t, err)
	var s storedTrust
	require.NoError(t, json.Unmarshal(data, &s))
	return s
}

func trustState(c *TransportClient) ([]string, *time.Time, uint64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.signingCertPEMs...), c.overlapExpiresAt, c.signingTrustGen
}

func TestReplaceSigningCertificatesRefusalChangesNothing(t *testing.T) {
	pinned := newReplaceRoot(t)
	later := time.Now().Add(time.Hour)
	valid := pinned.issue(t, 13, later, x509.ExtKeyUsageCodeSigning)
	oldA := pinned.issue(t, 20, later, x509.ExtKeyUsageCodeSigning)
	oldB := pinned.issue(t, 21, later, x509.ExtKeyUsageCodeSigning)

	saveErr := errors.New("save failed")
	type refusal struct {
		refusedSigningCert
		saveErr    error
		reportOnly bool
		wantIs     error
	}
	cases := []refusal{
		{refusedSigningCert: refusedSigningCert{"save_fails", valid, "persist identity: save failed"}, saveErr: saveErr, wantIs: saveErr},
		{refusedSigningCert: refusedSigningCert{"report_only", valid, "report-only"}, reportOnly: true, wantIs: ErrReportOnly},
	}
	for _, r := range pinned.refusedSigningCerts(t) {
		cases = append(cases, refusal{refusedSigningCert: r})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := minimalClientForPushTest(t)
			c.caCertPEM = string(pinned.pem)
			path := filepath.Join(t.TempDir(), "trust.json")
			write := persistTrustTo(path)
			deadline := time.Now().Add(24 * time.Hour).UTC()
			require.NoError(t, write([]string{oldA, oldB}, &deadline))
			c.signingCertPEMs = []string{oldA, oldB}
			c.overlapExpiresAt = &deadline
			c.signingTrustGen = 7
			saves := 0
			c.identityPersistFunc = func(pems []string, overlap *time.Time) error {
				saves++
				if tc.saveErr != nil {
					return tc.saveErr
				}
				return write(pems, overlap)
			}
			if tc.reportOnly {
				c.EnterReportOnly(ReasonTamperLocked, "test")
			}
			before, err := os.ReadFile(path) // #nosec G304 - test temp dir
			require.NoError(t, err)

			err = c.ReplaceSigningCertificates(tc.bundle)

			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.NotContains(t, err.Error(), "BEGIN CERTIFICATE")
			if tc.wantIs != nil {
				assert.ErrorIs(t, err, tc.wantIs)
			}
			if tc.saveErr != nil {
				assert.Equal(t, 1, saves)
			} else {
				assert.Zero(t, saves, "a refused certificate is never saved")
			}
			after, err := os.ReadFile(path) // #nosec G304 - test temp dir
			require.NoError(t, err)
			assert.Equal(t, before, after)
			pems, overlap, gen := trustState(c)
			assert.Equal(t, []string{oldA, oldB}, pems)
			require.NotNil(t, overlap)
			assert.True(t, overlap.Equal(deadline))
			assert.Equal(t, uint64(7), gen)
		})
	}
}

func TestReplaceSigningCertificatesReplacesWholeSetAndRefreshesHandler(t *testing.T) {
	ca := newTestCA(t)
	caPEM, err := ca.GetCACertificate()
	require.NoError(t, err)

	issue := func(name string) (string, signature.Signer) {
		crt, cerr := ca.GenerateSigningCertificate(&cfgcert.SigningCertConfig{CommonName: name, ValidityDays: 1, KeySize: 2048})
		require.NoError(t, cerr)
		s, serr := signature.NewSigner(&signature.SignerConfig{PrivateKeyPEM: crt.PrivateKeyPEM, CertificatePEM: crt.CertificatePEM})
		require.NoError(t, serr)
		return string(crt.CertificatePEM), s
	}
	oldAPEM, oldA := issue("old-a")
	oldBPEM, oldB := issue("old-b")
	newPEM, newSigner := issue("new")

	path := filepath.Join(t.TempDir(), "trust.json")
	c, err := NewTransportClient(&TransportConfig{
		ControllerURL:       "localhost:4433",
		CACertPEM:           string(caPEM),
		SigningCertPEMs:     []string{oldAPEM, oldBPEM},
		IdentityPersistFunc: persistTrustTo(path),
		Logger:              newTestLogger(t),
	})
	require.NoError(t, err)
	deadline := time.Now().Add(24 * time.Hour).UTC()
	c.mu.Lock()
	c.overlapExpiresAt = &deadline
	c.mu.Unlock()
	require.NoError(t, persistTrustTo(path)([]string{oldAPEM, oldBPEM}, &deadline))

	handler, err := c.setupCommandHandler(context.Background(), "test-steward")
	require.NoError(t, err)
	t.Cleanup(handler.Wait)
	handler.RegisterHandler(cpTypes.CommandReconnect, func(context.Context, *cpTypes.Command) error { return nil })
	c.mu.Lock()
	c.commandHandler = handler
	c.mu.Unlock()

	send := func(id string, signer signature.Signer) error {
		cmd := cpTypes.Command{
			ID: id, Type: cpTypes.CommandReconnect, StewardID: "test-steward",
			Timestamp: time.Now(), Params: map[string]interface{}{},
		}
		data, serr := cpTypes.CommandSigningBytes(&cmd, cpTypes.InterfaceParamsToStringMap(cmd.Params))
		require.NoError(t, serr)
		sig, serr := signer.Sign(data)
		require.NoError(t, serr)
		return handler.HandleCommand(context.Background(), &cpTypes.SignedCommand{Command: cmd, Signature: sig})
	}

	require.NoError(t, send("old-a-before", oldA))
	require.NoError(t, send("old-b-before", oldB))
	require.Error(t, send("new-before", newSigner))

	require.NoError(t, c.ReplaceSigningCertificates(newPEM))

	assert.NoError(t, send("new-after", newSigner))
	assert.Error(t, send("old-a-after", oldA))
	assert.Error(t, send("old-b-after", oldB))

	leaf, err := cfgcert.ParseCertificateFromPEM([]byte(newPEM))
	require.NoError(t, err)
	want := []string{signingLeafPEM(leaf)}
	pems, overlap, _ := trustState(c)
	assert.Equal(t, want, pems)
	assert.Nil(t, overlap)
	stored := readStoredTrust(t, path)
	assert.Equal(t, want, stored.PEMs)
	assert.Nil(t, stored.Overlap)
}

func TestReplaceSigningCertificatesStoresOnlyTheLeafOfAChain(t *testing.T) {
	leaf, intermediate, root := newSigningChain(t)
	path := filepath.Join(t.TempDir(), "trust.json")
	c := minimalClientForPushTest(t)
	c.caCertPEM = root
	c.identityPersistFunc = persistTrustTo(path)

	require.Error(t, c.ReplaceSigningCertificates(leaf), "the leaf needs its chain")
	require.NoError(t, c.ReplaceSigningCertificates(leaf+intermediate+root))

	pems, _, _ := trustState(c)
	assert.Equal(t, []string{leaf}, pems)
	assert.Equal(t, pems, readStoredTrust(t, path).PEMs)
}

func TestCheckedSigningCertificate(t *testing.T) {
	pinned := newReplaceRoot(t)
	valid := pinned.issue(t, 13, time.Now().Add(time.Hour), x509.ExtKeyUsageCodeSigning)
	chainLeaf, intermediate, chainRoot := newSigningChain(t)

	accepted := []struct{ name, bundle, ca, want string }{
		{"leaf", valid, string(pinned.pem), valid},
		{"leaf_with_intermediate", chainLeaf + intermediate, chainRoot, chainLeaf},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CheckedSigningCertificate(tc.bundle, tc.ca)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got, "only the leaf, in the form it is stored in")
		})
	}
	for _, tc := range pinned.refusedSigningCerts(t) {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CheckedSigningCertificate(tc.bundle, string(pinned.pem))
			require.ErrorContains(t, err, tc.want)
			assert.Empty(t, got)
		})
	}
	t.Run("no_pinned_ca", func(t *testing.T) {
		got, err := CheckedSigningCertificate(valid, "")
		require.Error(t, err)
		assert.Empty(t, got)
	})
}

func TestReplaceSigningCertificatesIsSerializedWithPushes(t *testing.T) {
	ca := newTestCA(t)
	oldPEM := string(newCodeSigningCert(t, ca))
	pushed := newCodeSigningCert(t, ca)
	replacement := string(newCodeSigningCert(t, ca))
	leaf, err := cfgcert.ParseCertificateFromPEM([]byte(replacement))
	require.NoError(t, err)
	replacementLeaf := signingLeafPEM(leaf)

	c := minimalClientForPushTest(t)
	pinCA(t, c, ca)

	var inside, overlaps atomic.Int32
	var storedMu sync.Mutex
	var stored []string
	c.identityPersistFunc = func(pems []string, _ *time.Time) error {
		if inside.Add(1) != 1 {
			overlaps.Add(1)
		}
		// Widens the window in which an unserialized update would show.
		time.Sleep(2 * time.Millisecond)
		storedMu.Lock()
		stored = append([]string(nil), pems...)
		storedMu.Unlock()
		inside.Add(-1)
		return nil
	}

	for round := 0; round < 40; round++ {
		c.mu.Lock()
		c.signingCertPEMs = []string{oldPEM}
		c.mu.Unlock()

		start := make(chan struct{})
		errs := make(chan error, 2)
		go func() {
			<-start
			errs <- c.ReplaceSigningCertificates(replacement)
		}()
		go func() {
			<-start
			errs <- c.handlePushSigningCert(context.Background(), pushCmd("p", map[string]interface{}{"cert_pem": b64(pushed)}))
		}()
		close(start)
		require.NoError(t, <-errs)
		require.NoError(t, <-errs)

		require.Zero(t, overlaps.Load(), "two trust updates interleaved (round %d)", round)
		pems, _, _ := trustState(c)
		storedMu.Lock()
		got := append([]string(nil), stored...)
		storedMu.Unlock()
		require.Equal(t, got, pems, "stored and in-memory sets differ (round %d)", round)
		require.Contains(t, pems, replacementLeaf, "replacement lost (round %d)", round)
		require.NotContains(t, pems, oldPEM, "replaced certificate came back (round %d)", round)
	}
}

func TestReplaceSigningCertificatesStartsNoFetch(t *testing.T) {
	c, sess, _, newPEM := newRotatedClient(t)
	c.mu.Lock()
	c.refetchConfigOnTrustChange = true
	c.mu.Unlock()

	require.NoError(t, c.ReplaceSigningCertificates(newPEM))

	assert.Never(t, func() bool { return sess.fetches.Load() > 0 }, 300*time.Millisecond, 10*time.Millisecond)
	c.mu.RLock()
	defer c.mu.RUnlock()
	assert.False(t, c.refetchConfigOnTrustChange)
}

// startCountingDataPlane is the real gRPC data plane provider, counting Start
// calls: a provider started and stopped again reports IsConnected false. Connect
// opens a real session but hands out the counting one, so a fetch over the new
// data connection can be observed without a controller.
type startCountingDataPlane struct {
	dataplaneInterfaces.DataPlaneProvider
	real    *grpcDP.Provider
	session *countingConfigSession
	starts  atomic.Int32
	onStart func() error
}

func (p *startCountingDataPlane) Start(ctx context.Context) error {
	p.starts.Add(1)
	if p.onStart != nil {
		if err := p.onStart(); err != nil {
			return err
		}
	}
	return p.DataPlaneProvider.Start(ctx)
}

func (p *startCountingDataPlane) Connect(ctx context.Context, addr string) (dataplaneInterfaces.DataPlaneSession, error) {
	if _, err := p.DataPlaneProvider.Connect(ctx, addr); err != nil {
		return nil, err
	}
	return p.session, nil
}

// switchableCP is a control plane whose connection state the test sets. It
// counts how often that state is read and how often a reconnect is asked for.
type switchableCP struct {
	*eventCapture
	up          atomic.Bool
	staleReads  atomic.Int32 // reads that still report a connection that is gone
	polls       atomic.Int32
	reconnects  atomic.Int32
	onReconnect func() error
}

func (s *switchableCP) IsConnected() bool {
	s.polls.Add(1)
	return s.staleReads.Add(-1) >= 0 || s.up.Load()
}

func (s *switchableCP) Reconnect(context.Context) error {
	s.reconnects.Add(1)
	if s.onReconnect != nil {
		return s.onReconnect()
	}
	return nil
}

// requireStillWaiting returns after the client has looked at the control
// connection three more times.
func (s *switchableCP) requireStillWaiting(t *testing.T) {
	t.Helper()
	from := s.polls.Load()
	require.Eventually(t, func() bool { return s.polls.Load() >= from+3 }, 10*time.Second, 10*time.Millisecond)
}

// newRedialClient is a client that can re-dial. Its control connection is up, it
// has no data connection yet, and the session dp hands out serves a
// configuration signed by a certificate the client trusts.
func newRedialClient(t *testing.T) (*TransportClient, *startCountingDataPlane, *switchableCP) {
	t.Helper()
	c, sess, capture, signingPEM := newRotatedClient(t)
	mgr, err := cfgcert.NewManager(&cfgcert.ManagerConfig{
		StoragePath: t.TempDir(),
		CAConfig:    &cfgcert.CAConfig{Organization: "T", Country: "US", ValidityDays: 1, KeySize: 2048},
	})
	require.NoError(t, err)
	provider := grpcDP.New()
	t.Cleanup(func() { _ = provider.Stop(context.Background()) })
	dp := &startCountingDataPlane{DataPlaneProvider: provider, real: provider, session: sess}
	cp := &switchableCP{eventCapture: capture}
	cp.up.Store(true)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.signingCertPEMs = []string{signingPEM}
	c.certManager = mgr
	c.transportAddress = "127.0.0.1:1"
	c.controlPlane = cp
	c.dataPlaneSession = nil
	c.dataPlane = dp
	return c, dp, cp
}

// readmissionFetchRunning reports whether a goroutine started by
// ReconnectReadmitted is alive.
func readmissionFetchRunning() bool {
	return goroutineIn("(*TransportClient).ReconnectReadmitted")
}

// goroutineIn reports whether a goroutine of this process has function on its stack.
func goroutineIn(function string) bool {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return strings.Contains(string(buf[:n]), function)
		}
		buf = make([]byte, 2*len(buf))
	}
}

// requireFetches waits until no goroutine of ReconnectReadmitted is left, so the
// number of fetches is final, and compares it with want.
func requireFetches(t *testing.T, dp *startCountingDataPlane, want int32) {
	t.Helper()
	require.Eventually(t, func() bool { return !readmissionFetchRunning() }, 10*time.Second, 10*time.Millisecond)
	require.Equal(t, want, dp.session.fetches.Load(), "configuration fetches")
}

func TestReconnectReadmittedReportOnlyGetsControlConnectionOnly(t *testing.T) {
	c, dp, cp := newRedialClient(t)
	c.EnterReportOnly(ReasonTamperLocked, "test")

	require.NoError(t, c.ReconnectReadmitted(t.Context()))

	requireFetches(t, dp, 0)
	assert.EqualValues(t, 1, cp.reconnects.Load())
	assert.Zero(t, dp.starts.Load(), "the data plane provider must never be started")
	c.mu.RLock()
	defer c.mu.RUnlock()
	assert.Nil(t, c.dataPlaneSession)
}

func TestReconnectReadmittedRenewsDataConnectionFirst(t *testing.T) {
	c, dp, cp := newRedialClient(t)
	cp.onReconnect = func() error {
		assert.EqualValues(t, 1, dp.starts.Load(), "the data connection comes first")
		assert.True(t, dp.real.IsConnected())
		c.mu.RLock()
		defer c.mu.RUnlock()
		assert.Same(t, dp.session, c.dataPlaneSession)
		return nil
	}

	require.NoError(t, c.ReconnectReadmitted(t.Context()))

	assert.EqualValues(t, 1, cp.reconnects.Load())
	requireFetches(t, dp, 1)
	assert.EqualValues(t, 1, dp.starts.Load())
}

// A failed step fails the call and starts no fetch. The next call works once the
// cause is gone.
func TestReconnectReadmittedFailureCanBeRetried(t *testing.T) {
	cause := errors.New("refused by test")
	fail := func() error { return cause }
	cases := []struct {
		name           string
		breakIt        func(*TransportClient, *startCountingDataPlane, *switchableCP)
		want           string
		wantReconnects int32
	}{
		{"tls_material_unusable", func(c *TransportClient, _ *startCountingDataPlane, _ *switchableCP) {
			c.caCertPEM = "not a certificate"
		}, "renew data connection: create TLS config", 0},
		{"data_provider_does_not_start", func(_ *TransportClient, dp *startCountingDataPlane, _ *switchableCP) {
			dp.onStart = fail
		}, "renew data connection: failed to start", 0},
		{"control_reconnect_fails", func(_ *TransportClient, _ *startCountingDataPlane, cp *switchableCP) {
			cp.onReconnect = fail
		}, "reconnect with new credentials", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, dp, cp := newRedialClient(t)
			goodCA := c.caCertPEM
			tc.breakIt(c, dp, cp)

			require.ErrorContains(t, c.ReconnectReadmitted(t.Context()), tc.want)
			assert.Equal(t, tc.wantReconnects, cp.reconnects.Load())
			assert.False(t, readmissionFetchRunning(), "a failed call leaves no goroutine")
			assert.Zero(t, dp.session.fetches.Load())

			c.caCertPEM, dp.onStart, cp.onReconnect = goodCA, nil, nil
			require.NoError(t, c.ReconnectReadmitted(t.Context()))
			assert.Equal(t, tc.wantReconnects+1, cp.reconnects.Load())
			requireFetches(t, dp, 1)
		})
	}
}

func TestReconnectReadmittedRefusesDisconnectedClient(t *testing.T) {
	c, dp, cp := newRedialClient(t)
	require.NoError(t, c.Disconnect(t.Context()))

	require.ErrorIs(t, c.ReconnectReadmitted(t.Context()), errClientDisconnected)

	assert.False(t, readmissionFetchRunning())
	assert.Zero(t, dp.starts.Load())
	assert.Zero(t, cp.reconnects.Load())
	assert.Zero(t, dp.session.fetches.Load())
}

// The configuration is fetched once when the control connection comes up, no
// matter how many calls were made before that, and again after a later call.
func TestReconnectReadmittedFetchesOnceWhenControlComesUp(t *testing.T) {
	for _, calls := range []int32{1, 2} {
		t.Run(fmt.Sprintf("calls_%d", calls), func(t *testing.T) {
			c, dp, cp := newRedialClient(t)
			cp.up.Store(false)
			for range calls {
				require.NoError(t, c.ReconnectReadmitted(t.Context()))
			}
			assert.Equal(t, calls, dp.starts.Load())
			assert.Equal(t, calls, cp.reconnects.Load())
			cp.requireStillWaiting(t)
			require.Zero(t, dp.session.fetches.Load(), "no fetch while the control connection is down")

			cp.up.Store(true)
			requireFetches(t, dp, 1)
			require.True(t, configApplied(cp.eventCapture)(), "the fetched configuration is applied")

			require.NoError(t, c.ReconnectReadmitted(t.Context()))
			requireFetches(t, dp, 2)
		})
	}
}

// A fetch without an answer is repeated a limited number of times. Only a data
// connection that was never established is renewed for that.
func TestReconnectReadmittedRepeatsAnUnansweredFetch(t *testing.T) {
	noAnswer := fmt.Errorf("fetch: %w", dataplaneInterfaces.ErrConfigNoAnswer)
	notConnected := fmt.Errorf("fetch: %w", dataplaneInterfaces.ErrConfigNotConnected)
	cases := []struct {
		name        string
		errs        []error // the first fetches fail with these, later ones are answered
		wantFetches int32
		wantDials   int32
		wantApplied bool
	}{
		{"slow controller keeps the connection", []error{noAnswer}, 2, 1, true},
		{"connection never established is renewed", []error{notConnected}, 2, 2, true},
		{"gives up after three", []error{notConnected, noAnswer, notConnected}, 3, 2, false},
		{"another failure is final", []error{errors.New("refused")}, 1, 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, dp, cp := newRedialClient(t)
			dp.session.fail = func(n int32) error {
				if int(n) <= len(tc.errs) {
					return tc.errs[n-1]
				}
				return nil
			}
			require.NoError(t, c.ReconnectReadmitted(t.Context()))
			requireFetches(t, dp, tc.wantFetches)
			assert.Equal(t, tc.wantDials, dp.starts.Load(), "dials of the data connection")
			assert.Equal(t, tc.wantApplied, configApplied(cp.eventCapture)())
		})
	}
}

// A client that stopped while a fetch had no answer does not ask again and gets
// no new data connection.
func TestReconnectReadmittedDoesNotRepeatOnAStoppedClient(t *testing.T) {
	cases := map[string]func(*testing.T, *TransportClient, context.CancelFunc){
		"context_cancelled": func(_ *testing.T, _ *TransportClient, cancel context.CancelFunc) { cancel() },
		"client_disconnected": func(t *testing.T, c *TransportClient, _ context.CancelFunc) {
			assert.NoError(t, c.Disconnect(context.Background()))
		},
	}
	for name, end := range cases {
		for _, fetchErr := range []error{dataplaneInterfaces.ErrConfigNoAnswer, dataplaneInterfaces.ErrConfigNotConnected} {
			t.Run(name+"/"+fetchErr.Error(), func(t *testing.T) {
				c, dp, _ := newRedialClient(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				dp.session.fail = func(int32) error {
					end(t, c, cancel)
					return fetchErr
				}
				require.NoError(t, c.ReconnectReadmitted(ctx))
				requireFetches(t, dp, 1)
				assert.EqualValues(t, 1, dp.starts.Load())
			})
		}
	}
}

// Renewals and re-dials that overlap run one after the other: the provider
// refuses a start while it is started.
func TestRenewDataPlaneIsSerializedWithRedials(t *testing.T) {
	c, dp, _ := newRedialClient(t)
	require.NoError(t, c.redialDataPlane(t.Context()))
	errs := make(chan error, 40)
	var wg sync.WaitGroup
	for range cap(errs) / 2 {
		wg.Go(func() { errs <- c.redialDataPlane(t.Context()) })
		wg.Go(func() { errs <- c.renewDataPlane(t.Context(), c.currentDataPlaneSession()) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		assert.NoError(t, err)
	}
	assert.True(t, dp.real.IsConnected())
}

// A re-admission that renewed the data connection while a fetch on the previous
// one had no answer keeps its connection.
func TestRenewDataPlaneKeepsALaterConnection(t *testing.T) {
	c, dp, _ := newRedialClient(t)
	require.NoError(t, c.redialDataPlane(t.Context()))
	require.NoError(t, c.renewDataPlane(t.Context(), newTestSession()))
	assert.EqualValues(t, 1, dp.starts.Load())
	require.NoError(t, c.renewDataPlane(t.Context(), c.currentDataPlaneSession()))
	assert.EqualValues(t, 2, dp.starts.Load())
}

// The client does not take one connected report right after a re-dial for the new
// connection. The gRPC provider reports connected only while its current stream is
// open; the control plane of this test reports the old connection once.
func TestReconnectReadmittedIgnoresTheOldConnection(t *testing.T) {
	c, dp, cp := newRedialClient(t)
	cp.onReconnect = func() error {
		cp.up.Store(false)
		cp.staleReads.Store(1)
		return nil
	}

	require.NoError(t, c.ReconnectReadmitted(t.Context()))
	cp.requireStillWaiting(t)
	require.Zero(t, dp.session.fetches.Load(), "no fetch before the new control connection is up")

	cp.up.Store(true)
	requireFetches(t, dp, 1)
}

func TestReconnectReadmittedStopsWaitingWithoutFetch(t *testing.T) {
	cases := map[string]func(*testing.T, *TransportClient, context.CancelFunc){
		"context_cancelled": func(_ *testing.T, _ *TransportClient, cancel context.CancelFunc) { cancel() },
		"client_disconnected": func(t *testing.T, c *TransportClient, _ context.CancelFunc) {
			require.NoError(t, c.Disconnect(context.Background()))
		},
		"report_only": func(_ *testing.T, c *TransportClient, _ context.CancelFunc) {
			c.EnterReportOnly(ReasonTamperLocked, "test")
		},
	}
	for name, end := range cases {
		t.Run(name, func(t *testing.T) {
			c, dp, cp := newRedialClient(t)
			cp.up.Store(false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			require.NoError(t, c.ReconnectReadmitted(ctx))
			cp.requireStillWaiting(t)
			require.True(t, readmissionFetchRunning(), "the goroutine must be visible while it waits")
			end(t, c, cancel)
			requireFetches(t, dp, 0)
		})
	}
}

// A client that disconnected gets no new data connection, and one that
// disconnects or enters report-only while the re-dial runs keeps none.
func TestRedialDataPlaneLeavesNothingOpenOnAStoppedClient(t *testing.T) {
	ctx := context.Background()
	requireClosed := func(t *testing.T, c *TransportClient, dp *startCountingDataPlane) {
		t.Helper()
		assert.False(t, dp.real.IsConnected(), "the provider is stopped")
		c.mu.RLock()
		defer c.mu.RUnlock()
		assert.Nil(t, c.dataPlaneSession)
	}

	t.Run("open client", func(t *testing.T) {
		c, dp, _ := newRedialClient(t)
		require.NoError(t, c.redialDataPlane(ctx))
		assert.True(t, dp.real.IsConnected())
	})
	t.Run("already disconnected", func(t *testing.T) {
		c, dp, _ := newRedialClient(t)
		require.NoError(t, c.Disconnect(ctx))
		assert.False(t, c.waitControlStream(ctx), "an open control connection does not matter")
		require.ErrorIs(t, c.redialDataPlane(ctx), errClientDisconnected)
		assert.Zero(t, dp.starts.Load())
		requireClosed(t, c, dp)
	})
	t.Run("disconnects during the re-dial", func(t *testing.T) {
		c, dp, _ := newRedialClient(t)
		dp.onStart = func() error { return c.Disconnect(ctx) }
		require.ErrorIs(t, c.redialDataPlane(ctx), errClientDisconnected)
		requireClosed(t, c, dp)
	})
	t.Run("enters report-only during the re-dial", func(t *testing.T) {
		c, dp, _ := newRedialClient(t)
		dp.onStart = func() error {
			c.EnterReportOnly(ReasonTamperLocked, "test")
			return nil
		}
		require.ErrorIs(t, c.redialDataPlane(ctx), ErrReportOnly)
		requireClosed(t, c, dp)
	})
}
