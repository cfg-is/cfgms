// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/client"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration/identity"
)

// rootMode is how a steward is configured and what its enrollment recorded. Root
// A is the one it enrolled under.
type rootMode struct {
	name     string
	source   TrustSource
	recorded string // trust mode in the identity; "" when none is recorded
	pin      bool   // the identity records the pin of A
	list     bool   // the build has a baked root list that holds A
}

var (
	bakedNone     = rootMode{name: "compile-baked without a list", source: trustSourceCompileBaked, recorded: "compile-baked"}
	bakedList     = rootMode{name: "compile-baked with a list", source: trustSourceCompileBaked, recorded: "compile-baked", list: true}
	installPinned = rootMode{name: "install-pinned", source: trustSourceInstallPinned, recorded: "install-pinned", pin: true}
	tofuPinned    = rootMode{name: "TOFU", source: trustSourceTOFU, recorded: "tofu", pin: true}
	unrecorded    = rootMode{name: "no recorded mode", source: trustSourceCompileBaked}

	allRootModes = []rootMode{bakedNone, bakedList, installPinned, tofuPinned, unrecorded}
)

func forRootModes(t *testing.T, modes []rootMode, run func(t *testing.T, mode rootMode)) {
	t.Helper()
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) { run(t, mode) })
	}
}

// rootSteward is a steward and its controller under root A: a real HTTPS API and
// a real transport.
type rootSteward struct {
	*lifecycleHarness
	mode      rootMode
	rootA     string
	installCA string
	sink      *alarmSink
}

func newRootSteward(t *testing.T, mode rootMode) *rootSteward {
	t.Helper()
	return newRootStewardOn(t, mode, newReadmitTestController(t, "issue"))
}

// newRootStewardOn configures an empty steward of mode for controller, whose CA
// is the steward's root A.
func newRootStewardOn(t *testing.T, mode rootMode, controller *readmitTestController) *rootSteward {
	t.Helper()
	shortAdmissionWindow(t)
	h, address, _ := newLifecycleServerOn(t, controller, 3*time.Hour)
	controller.serveTLS(t)
	controller.transportAddress, controller.stewardID = address, h.ks.DeviceID()
	s := &rootSteward{lifecycleHarness: h, mode: mode, rootA: controller.caPEM, sink: observeRootRefusals(t)}
	if mode.source == trustSourceInstallPinned {
		s.installCA = s.rootA
	}
	pointCertStoreAt(t, h.dir)
	trustHTTPSRoot(t, s.rootA)
	prevPlatform := platformCACertPath
	platformPath := filepath.Join(t.TempDir(), "controller-ca.crt")
	platformCACertPath = func() string { return platformPath }
	t.Cleanup(func() { platformCACertPath = prevPlatform })
	baked := ""
	if mode.list {
		baked = rootFingerprint(t, s.rootA)
	}
	setBaked(t, baked)
	return s
}

// trustHTTPSRoot makes caPEM the CA of the controller's HTTPS API, as the
// installer's CA file does. An install-pinned steward uses its install CA.
func trustHTTPSRoot(t *testing.T, caPEM string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "https-ca.crt")
	require.NoError(t, os.WriteFile(path, []byte(caPEM), 0o600))
	t.Setenv("CFGMS_HTTP_CA_CERT_PATH", path)
}

func pointCertStoreAt(t *testing.T, dir string) {
	t.Helper()
	prev := certStoreDirResolver
	certStoreDirResolver = func() string { return dir }
	t.Cleanup(func() { certStoreDirResolver = prev })
}

// observeRootRefusals replaces the system log and clears the controller-root reason.
func observeRootRefusals(t *testing.T) *alarmSink {
	t.Helper()
	sink := &alarmSink{}
	prev := newSystemLogSink
	newSystemLogSink = func() systemLogWriter { return sink }
	startupReasons.Clear(controllerRootReasonComponent)
	t.Cleanup(func() {
		newSystemLogSink = prev
		startupReasons.Clear(controllerRootReasonComponent)
	})
	return sink
}

func rootFingerprint(t *testing.T, caPEM string) string {
	t.Helper()
	fp, err := computeCAPEMFingerprint(caPEM)
	require.NoError(t, err)
	return fp
}

// enroll stores in dir what an enrollment under A leaves behind, with a transport
// that refuses the identity so that a start asks for re-admission at once.
func (s *rootSteward) enroll(t *testing.T, dir string) {
	t.Helper()
	issued := issueStewardCert(t, s.controller.certMgr, &cert.ClientCertConfig{CommonName: s.ks.DeviceID(), ClientID: s.ks.DeviceID(), ValidityDays: 30})
	seedPooledCA(t, dir)
	require.NotNil(t, buildClientCertManagerAtPath(dir, string(issued.CertificatePEM), string(issued.PrivateKeyPEM), "", logging.NewLogger("error")))
	id := StewardIdentity{
		StewardID: s.ks.DeviceID(), TenantID: lifecycleTenant, TransportAddress: "127.0.0.1:1",
		CACertPEM: s.rootA, ServerCertPEM: string(s.controller.serverCert.CertificatePEM), TrustMode: s.mode.recorded,
	}
	if s.mode.pin {
		id.CAPinFingerprint = rootFingerprint(t, s.rootA)
	}
	require.NoError(t, saveIdentity(dir, id))
	if s.mode.source == trustSourceTOFU {
		require.NoError(t, os.WriteFile(platformCACertPath(), []byte(s.rootA), 0o444))
	}
	s.fixture(dir).pointAtRefusingController(t)
}

func (s *rootSteward) fixture(dir string) *storedIdentityFixture {
	return &storedIdentityFixture{certStoreDir: dir, caPEM: s.rootA, server: s.controller.serverCert}
}

func newEnrolledSteward(t *testing.T, mode rootMode) *rootSteward {
	t.Helper()
	s := newRootSteward(t, mode)
	s.enroll(t, s.dir)
	return s
}

func (s *rootSteward) registerAndConnect(ctx context.Context) (*client.TransportClient, error) {
	return registerAndConnect(ctx, "tok", s.controller.server.URL, s.mode.source, s.installCA, s.ks, false, logging.NewLogger("error"))
}

// start makes one start that is expected to fail.
func (s *rootSteward) start(t *testing.T) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), lifecycleConnectBound)
	defer cancel()
	tc, err := s.registerAndConnect(ctx)
	if tc != nil {
		releaseReconnected(t, tc)
	}
	return err
}

// startConnected makes one start that connects.
func (s *rootSteward) startConnected(t *testing.T) {
	t.Helper()
	s.connect(t, func(ctx context.Context, cancel context.CancelFunc) (*client.TransportClient, error) {
		return connectWithin(lifecycleConnectBound, cancel, func() (*client.TransportClient, error) {
			return s.registerAndConnect(ctx)
		})
	})
}

// storeFiles maps every file of the certificate store to its content, without the
// pending request and pacing files.
func storeFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	transient := []string{pendingStateFileName, refreshPendingStateFileName, readmitPaceFileName}
	files := map[string]string{}
	for _, name := range listFiles(t, dir) {
		if slices.Contains(transient, name) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- test-owned directory
		require.NoError(t, err)
		files[name] = string(data)
	}
	require.Contains(t, files, identityFileName)
	return files
}

// requireRefused makes one start and requires that it refuses the controller root
// and changes no stored file.
func (s *rootSteward) requireRefused(t *testing.T) {
	t.Helper()
	before := storeFiles(t, s.dir)
	require.ErrorIs(t, s.start(t), registration.ErrControllerRootRefused)
	assert.Equal(t, before, storeFiles(t, s.dir))
}

// useRootB makes the controller issue under, and name, another root.
func (s *rootSteward) useRootB(t *testing.T) string {
	t.Helper()
	mgr, _ := newPooledCA(t)
	rootB := caCertOf(t, mgr)
	s.controller.setIssuer(mgr, rootB)
	return rootB
}

// forgetDevice makes the controller answer re-admission with "unknown device" and
// registration with code.
func (s *rootSteward) forgetDevice(code int) {
	s.controller.unknown, s.controller.registerCode = true, code
}

func TestControllerRoot_ReadmissionUnderAnotherRootKeepsTheIdentity(t *testing.T) {
	noPin := installPinned
	noPin.name, noPin.pin = "install-pinned with no recorded pin", false
	both := bakedList
	both.name = "compile-baked, both roots listed"

	forRootModes(t, append(slices.Clone(allRootModes), noPin, both), func(t *testing.T, mode rootMode) {
		s := newEnrolledSteward(t, mode)
		rootB := s.useRootB(t)
		if mode.name == both.name {
			setBaked(t, rootFingerprint(t, s.rootA)+","+rootFingerprint(t, rootB))
		}

		s.requireRefused(t)

		assert.Equal(t, 1, s.completes(), "re-admission was asked")
		assert.Zero(t, s.controller.registers.Load())
	})
}

func TestControllerRoot_ReadmissionAcceptsThePinnedRoot(t *testing.T) {
	answers := map[string]func(rootA string) string{
		"other PEM white space": func(rootA string) string { return "\n\n" + strings.TrimSpace(rootA) + "\n\n\n" },
		"no CA":                 func(string) string { return "" },
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			forRootModes(t, allRootModes, func(t *testing.T, mode rootMode) {
				s := newEnrolledSteward(t, mode)
				s.controller.setIssuer(s.controller.certMgr, answer(s.rootA))

				s.startConnected(t)

				assert.Equal(t, 1, s.completes())
				assert.Equal(t, s.rootA, s.storedIdentity(t).CACertPEM)
			})
		})
	}
}

func TestControllerRoot_RegistrationWithARebuiltControllerKeepsTheRoot(t *testing.T) {
	root, server := newPooledCA(t)
	intermediate := newIntermediateCertManager(t, root, "rebuilt intermediate")

	forRootModes(t, allRootModes, func(t *testing.T, mode rootMode) {
		s := newRootStewardOn(t, mode, newReadmitTestControllerOn(t, root, server, "issue"))
		s.enroll(t, s.dir)
		s.controller.setIssuer(intermediate, s.rootA)
		s.forgetDevice(http.StatusOK)

		s.startConnected(t)

		assert.Equal(t, int32(1), s.controller.registers.Load())
		assert.Equal(t, rootFingerprint(t, s.rootA), rootFingerprint(t, s.storedIdentity(t).CACertPEM))
		assert.Equal(t, s.ks.DeviceID(), s.newestClientCert(t).Subject.CommonName)
		assert.Equal(t, "rebuilt intermediate", s.newestClientCert(t).Issuer.CommonName)
	})
}

func TestControllerRoot_RegistrationUnderAnotherRootKeepsTheIdentityAndTermFence(t *testing.T) {
	forRootModes(t, allRootModes, func(t *testing.T, mode rootMode) {
		s := newEnrolledSteward(t, mode)
		s.useRootB(t)
		s.forgetDevice(http.StatusOK)
		fence := stewardconfig.NewFenceRatchet(s.dir)
		require.NoError(t, fence.Save(true, 10))

		s.requireRefused(t)

		assert.Equal(t, int32(1), s.controller.registers.Load())
		set, highest, err := fence.Load()
		require.NoError(t, err)
		assert.True(t, set)
		assert.Equal(t, uint64(10), highest)
	})
}

func hasControllerRootReason(reasons []cpTypes.HealthReason) bool {
	return slices.ContainsFunc(reasons, func(r cpTypes.HealthReason) bool {
		return r.Component == controllerRootReasonComponent && r.Code == controllerRootRefusedCode
	})
}

func TestControllerRoot_ConnectLoopRetriesAfterARefusalAndConnects(t *testing.T) {
	s := newEnrolledSteward(t, bakedNone)
	signerA := s.controller.certMgr
	s.useRootB(t)
	for range 2 {
		s.requireRefused(t)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	attempts := make(chan error, 8)
	connected := make(chan *client.TransportClient, 1)
	tamperCh := make(chan *tamperFault, 1)
	logger := logging.NewLogger("error")
	done := make(chan struct{})
	loop := &controllerConnectLoop{
		ctx: ctx, subsys: newStartupSubsystemState(logger), mu: &sync.Mutex{}, logger: logger,
		rejectedRetry: time.Hour, pendingPoll: time.Hour, connectedCh: connected, tamperCh: tamperCh,
		connect: func() (*client.TransportClient, error) {
			tc, err := s.registerAndConnect(ctx)
			attempts <- err
			return tc, err
		},
	}
	go func() { defer close(done); loop.run() }()
	t.Cleanup(func() { cancel(); <-done })

	next := func() error {
		t.Helper()
		select {
		case err := <-attempts:
			return err
		case <-time.After(30 * time.Second):
			t.Fatal("no connect attempt")
			return nil
		}
	}
	require.ErrorIs(t, next(), registration.ErrControllerRootRefused)
	assert.True(t, hasControllerRootReason(startupReasons.List()))
	assert.Equal(t, []string{controllerRootRefusedCode}, s.sink.written(), "one system log entry over three refusals")

	s.controller.setIssuer(signerA, s.rootA)
	require.NoError(t, next())

	select {
	case hb := <-s.heartbeats:
		assert.True(t, hasControllerRootReason(hb.Reasons), "the first heartbeat names the refusal")
	case <-time.After(30 * time.Second):
		t.Fatal("no heartbeat")
	}

	select {
	case tc := <-connected:
		releaseReconnected(t, tc)
		assert.False(t, hasControllerRootReason(tc.HealthReasons()))
	case <-time.After(30 * time.Second):
		t.Fatal("the loop did not deliver the client")
	}
	assert.False(t, hasControllerRootReason(startupReasons.List()))
	assert.Empty(t, tamperCh)
	assert.Equal(t, []string{controllerRootRefusedCode}, s.sink.written())
}

func TestControllerRoot_ReadmissionAfterARegistrationConflict(t *testing.T) {
	conflicting := func(t *testing.T) *rootSteward {
		s := newEnrolledSteward(t, bakedNone)
		s.controller.unknownOnce.Store(true)
		s.controller.registerCode = http.StatusConflict
		return s
	}

	t.Run("another root", func(t *testing.T) {
		s := conflicting(t)
		s.useRootB(t)
		s.requireRefused(t)
		assert.Equal(t, int32(1), s.controller.registers.Load())
		assert.Equal(t, 1, s.completes())
	})

	t.Run("the pinned root", func(t *testing.T) {
		s := conflicting(t)
		s.startConnected(t)
		assert.Equal(t, int32(1), s.controller.registers.Load())
		assert.Equal(t, 1, s.completes())
		assert.Equal(t, s.rootA, s.storedIdentity(t).CACertPEM)
	})
}

// stopWhilePending starts the steward of dir and stops it once its registration
// waits for approval.
func (s *rootSteward) stopWhilePending(t *testing.T, dir string) {
	t.Helper()
	pointCertStoreAt(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := s.registerAndConnect(ctx)
		done <- err
	}()
	require.Eventually(t, func() bool {
		pending, err := loadPendingState(dir)
		return err == nil && pending != nil
	}, 30*time.Second, 20*time.Millisecond)
	cancel()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("the stopped start did not return")
	}
}

// The two resumed starts run together so that they share the first poll's wait.
func TestControllerRoot_ResumedPendingRegistration(t *testing.T) {
	s := newRootSteward(t, bakedNone)
	other, same := s.dir, t.TempDir()
	s.forgetDevice(http.StatusAccepted)
	for _, dir := range []string{other, same} {
		s.enroll(t, dir)
		s.stopWhilePending(t, dir)
	}
	mgrB, _ := newPooledCA(t)
	s.controller.mu.Lock()
	s.controller.issuers["registration-1"] = testIssuer{mgr: mgrB, caPEM: caCertOf(t, mgrB)}
	s.controller.mu.Unlock()
	before := storeFiles(t, other)

	ctx, cancel := context.WithTimeout(context.Background(), lifecycleConnectBound)
	t.Cleanup(cancel)
	type result struct {
		tc  *client.TransportClient
		err error
	}
	resume := func(dir string) <-chan result {
		done := make(chan result, 1)
		go func() {
			tc, err := registerWithToken(ctx, dir, "tok", s.controller.server.URL, s.mode.source, "", "", s.ks, "",
				stewardconfig.StewardConfig{}, false, logging.NewLogger("error"))
			done <- result{tc, err}
		}()
		return done
	}
	otherDone, sameDone := resume(other), resume(same)
	refused, accepted := <-otherDone, <-sameDone
	if accepted.tc != nil {
		releaseReconnected(t, accepted.tc)
	}

	require.ErrorIs(t, refused.err, registration.ErrControllerRootRefused)
	assert.Equal(t, before, storeFiles(t, other))
	require.NoError(t, accepted.err)
	id, err := loadIdentity(same)
	require.NoError(t, err)
	assert.Equal(t, s.rootA, id.CACertPEM)
	assert.Equal(t, s.controller.transportAddress, id.TransportAddress)
	assert.Equal(t, int32(2), s.controller.registers.Load(), "a resumed start files no second registration")
}

func TestControllerRoot_ReKeyedCopyKeepsTheRoot(t *testing.T) {
	s := newEnrolledSteward(t, bakedNone)
	s.fixture(s.dir).pointAtCopyRefusingController(t)

	require.Error(t, s.start(t), "the registration does not complete")
	id, err := loadIdentity(s.dir)
	require.NoError(t, err)
	require.Nil(t, id, "the copied identity is discarded")

	signerA := s.controller.certMgr
	s.useRootB(t)
	s.controller.registerCode = http.StatusOK
	require.ErrorIs(t, s.start(t), registration.ErrControllerRootRefused)
	id, err = loadIdentity(s.dir)
	require.NoError(t, err)
	require.Nil(t, id)

	s.controller.setIssuer(signerA, s.rootA)
	s.startConnected(t)
	assert.Equal(t, s.rootA, s.storedIdentity(t).CACertPEM)
}

func TestControllerRoot_MalformedBakedListAcceptsNoCA(t *testing.T) {
	t.Run("enrolled steward", func(t *testing.T) {
		s := newEnrolledSteward(t, bakedNone)
		setBaked(t, "NOTHEX")
		s.forgetDevice(http.StatusOK)
		s.requireRefused(t)
		assert.Equal(t, int32(1), s.controller.registers.Load())
	})

	t.Run("first enrollment", func(t *testing.T) {
		s := newRootSteward(t, bakedNone)
		setBaked(t, "NOTHEX")
		s.controller.registerCode = http.StatusOK
		require.Error(t, s.start(t))
		assert.Equal(t, int32(1), s.controller.registers.Load())
		assert.NoFileExists(t, filepath.Join(s.dir, identityFileName))
	})
}

func TestControllerRoot_ClientCertificateMustChainToTheNamedRoot(t *testing.T) {
	s := newEnrolledSteward(t, bakedNone)
	mgrB, _ := newPooledCA(t)
	s.controller.setIssuer(mgrB, s.rootA)
	s.forgetDevice(http.StatusOK)

	s.requireRefused(t)

	assert.Equal(t, int32(1), s.controller.registers.Load())
}

// otherIssuerAnswers are responses whose client certificate another CA issued,
// by the CA they name.
var otherIssuerAnswers = map[string]func(rootA string) string{
	"the pinned CA named": func(rootA string) string { return rootA },
	"no CA named":         func(string) string { return "" },
}

// saveTermFence records a term in the fence of dir and returns a check that it is
// still there.
func saveTermFence(t *testing.T, dir string) (requireKept func()) {
	t.Helper()
	fence := stewardconfig.NewFenceRatchet(dir)
	require.NoError(t, fence.Save(true, 10))
	return func() {
		t.Helper()
		set, highest, err := fence.Load()
		require.NoError(t, err)
		assert.True(t, set)
		assert.Equal(t, uint64(10), highest)
	}
}

func TestControllerRoot_ReadmissionRequiresACertificateOfTheRoot(t *testing.T) {
	for name, named := range otherIssuerAnswers {
		t.Run(name, func(t *testing.T) {
			forRootModes(t, allRootModes, func(t *testing.T, mode rootMode) {
				s := newEnrolledSteward(t, mode)
				mgrB, _ := newPooledCA(t)
				s.controller.setIssuer(mgrB, named(s.rootA))
				requireFenceKept := saveTermFence(t, s.dir)

				s.requireRefused(t)

				requireFenceKept()
				assert.Equal(t, 1, s.completes())
				assert.Zero(t, s.controller.registers.Load())
			})
		})
	}
}

// Without a CA, a pin and a baked list the response is taken as it is.
func TestControllerRoot_ReadmissionOfAnIdentityWithoutARoot(t *testing.T) {
	mgr, _ := newPooledCA(t)
	caPEM := caCertOf(t, mgr)
	issued := issueStewardCert(t, mgr, &cert.ClientCertConfig{CommonName: "s", ClientID: "s", ValidityDays: 1})
	readmitted := func(id StewardIdentity, resp registration.RefreshCompleteResponse) (string, error) {
		keptCA, _, err := readmittedCA(t.TempDir(), &id, trustSourceCompileBaked, "", &resp, string(issued.PrivateKeyPEM))
		return keptCA, err
	}
	certOnly := registration.RefreshCompleteResponse{ClientCert: string(issued.CertificatePEM)}
	withCA := certOnly
	withCA.CACert = caPEM

	setBaked(t, "")
	keptCA, err := readmitted(StewardIdentity{StewardID: "s"}, certOnly)
	require.NoError(t, err)
	assert.Empty(t, keptCA)
	keptCA, err = readmitted(StewardIdentity{StewardID: "s"}, withCA)
	require.NoError(t, err)
	assert.Equal(t, caPEM, keptCA)
	_, err = readmitted(StewardIdentity{StewardID: "s"}, registration.RefreshCompleteResponse{})
	require.ErrorIs(t, err, registration.ErrControllerRootRefused)
	_, err = readmitted(StewardIdentity{StewardID: "s", CAPinFingerprint: rootFingerprint(t, caPEM)}, certOnly)
	require.ErrorIs(t, err, registration.ErrControllerRootRefused, "a pin alone cannot prove the certificate")

	setBaked(t, rootFingerprint(t, caPEM))
	_, err = readmitted(StewardIdentity{StewardID: "s"}, certOnly)
	require.ErrorIs(t, err, registration.ErrControllerRootRefused)
	_, err = readmitted(StewardIdentity{StewardID: "s"}, withCA)
	require.NoError(t, err)
}

func TestControllerRoot_ReadmissionRequiresAClientCertificate(t *testing.T) {
	for name, named := range otherIssuerAnswers {
		t.Run(name, func(t *testing.T) {
			s := newEnrolledSteward(t, bakedNone)
			s.controller.setIssuer(s.controller.certMgr, named(s.rootA))
			s.controller.omitClientCert = true

			s.requireRefused(t)

			assert.Equal(t, 1, s.completes())
			assert.Zero(t, s.controller.registers.Load())
		})
	}
}

func TestControllerRoot_ApprovedReadmissionUnderAnotherRootKeepsTheIdentity(t *testing.T) {
	forRootModes(t, allRootModes, func(t *testing.T, mode rootMode) {
		s := newEnrolledSteward(t, mode)
		s.controller.completeMode = "queue"
		require.ErrorIs(t, s.start(t), registration.ErrRefreshPending)
		s.useRootB(t)
		s.controller.mu.Lock()
		s.controller.approved = true
		s.controller.mu.Unlock()

		s.requireRefused(t)

		assert.Len(t, s.controller.claims, 1)
		assert.Zero(t, s.controller.registers.Load())
	})
}

func TestControllerRoot_RunningStewardKeepsItsCertificateAndRecovers(t *testing.T) {
	type answer struct {
		otherCertificate bool
		named            func(rootA, rootB string) string
	}
	answers := map[string]answer{
		"another root": {true, func(_, rootB string) string { return rootB }},
		"the pinned CA named, another certificate": {true, func(rootA, _ string) string { return rootA }},
		"no CA named, another certificate":         {true, func(string, string) string { return "" }},
	}
	for name, a := range answers {
		t.Run(name, func(t *testing.T) {
			sink := observeRootRefusals(t)
			h, lc := newDueLifecycle(t, lifecycleInWindow)
			signerA, rootA := h.controller.certMgr, h.controller.caPEM
			mgrB, _ := newPooledCA(t)
			h.controller.setIssuer(mgrB, a.named(rootA, caCertOf(t, mgrB)))
			requireFenceKept := saveTermFence(t, h.dir)
			before := storeFiles(t, h.dir)
			original := h.newestClientSerial(t)

			require.False(t, lc.checkOnce(context.Background()))

			assert.Equal(t, original, h.newestClientSerial(t))
			assert.True(t, h.tc.ControlStreamConnected())
			for _, serial := range h.presentedSerials() {
				assert.Equal(t, original, serial, "no handshake with another certificate")
			}
			assert.True(t, hasControllerRootReason(h.tc.HealthReasons()))
			assert.Equal(t, []string{controllerRootRefusedCode}, sink.written())
			assert.Equal(t, before, storeFiles(t, h.dir))
			requireFenceKept()

			h.controller.setIssuer(signerA, rootA)
			require.True(t, lc.checkOnce(context.Background()))

			assert.NotEqual(t, original, h.newestClientSerial(t))
			assert.False(t, hasControllerRootReason(h.tc.HealthReasons()))
			assert.False(t, hasControllerRootReason(startupReasons.List()))
		})
	}
}

// requireRetried requires that the connect loop goes on after err with its backoff.
func requireRetried(t *testing.T, err error) {
	t.Helper()
	assert.False(t, isTrustDowngrade(err))
	tamperCh := make(chan *tamperFault, 1)
	loop := &controllerConnectLoop{tamperCh: tamperCh, logger: logging.NewLogger("error")}
	wait, isBackoff, stop := loop.retryWait(err, time.Second)
	assert.Equal(t, time.Second, wait)
	assert.True(t, isBackoff)
	assert.False(t, stop)
	assert.Empty(t, tamperCh)
}

func TestControllerRoot_ResponseTextDoesNotStopTheConnectLoop(t *testing.T) {
	const phrase = "trust downgrade rejected"

	t.Run("an approved registration", func(t *testing.T) {
		root, server := newPooledCA(t)
		// Two CAs with one subject: the certificate check names the one in the chain.
		inChain := newIntermediateCertManager(t, root, phrase)
		s := newRootStewardOn(t, bakedNone, newReadmitTestControllerOn(t, root, server, "issue"))
		s.enroll(t, s.dir)
		otherRoot, _ := newPooledCA(t)
		s.controller.setIssuer(newIntermediateCertManager(t, otherRoot, phrase), s.rootA)
		inChainCert := issueStewardCert(t, inChain, &cert.ClientCertConfig{CommonName: "steward-in-chain", ClientID: "steward-in-chain", ValidityDays: 1})
		s.controller.setIssuerChain(string(inChainCert.IssuerChainPEM))
		s.forgetDevice(http.StatusOK)

		err := s.start(t)

		require.ErrorIs(t, err, registration.ErrControllerRootRefused)
		require.Contains(t, err.Error(), phrase, "the response text reaches the error")
		requireRetried(t, err)
	})

	t.Run("a server error", func(t *testing.T) {
		s := newRootSteward(t, bakedNone)
		s.controller.registerCode, s.controller.registerBody = http.StatusInternalServerError, phrase

		err := s.start(t)

		require.ErrorContains(t, err, phrase)
		requireRetried(t, err)
	})

	t.Run("a weaker trust source is still a downgrade", func(t *testing.T) {
		id := &StewardIdentity{TrustMode: "install-pinned", ServerCertPEM: "server"}
		assert.True(t, isTrustDowngrade(checkTrustDowngrade(trustSourceTOFU, "", id)))
		assert.True(t, isTrustDowngrade(checkStoredIdentityUsable(id, trustSourceTOFU)))
	})
}

func TestControllerRoot_ReKeyedCopyKeepsItsMarkerUntilItsIdentityIsStored(t *testing.T) {
	s := newEnrolledSteward(t, bakedNone)
	s.fixture(s.dir).pointAtCopyRefusingController(t)
	s.controller.registerCode = http.StatusOK
	identityPath := filepath.Join(s.dir, identityFileName)
	// A directory at the identity file's path: the new identity cannot be written.
	s.controller.beforeRegister = func() {
		assert.NoError(t, os.MkdirAll(filepath.Join(identityPath, "occupied"), 0o700))
	}

	ctx, cancel := context.WithTimeout(context.Background(), lifecycleConnectBound)
	t.Cleanup(cancel)
	tc, err := s.registerAndConnect(ctx)
	require.NoError(t, err)
	require.Eventually(t, tc.ControlStreamConnected, 10*time.Second, 20*time.Millisecond)
	stopCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	require.NoError(t, tc.Disconnect(stopCtx))
	require.DirExists(t, identityPath, "no identity was written")
	marker, err := loadCloneMarker(s.dir)
	require.NoError(t, err)
	require.NotNil(t, marker)
	assert.Equal(t, rootFingerprint(t, s.rootA), marker.PinnedRoot)

	s.useRootB(t)
	require.ErrorIs(t, s.start(t), registration.ErrControllerRootRefused)
	assert.Equal(t, int32(2), s.controller.registers.Load())
	kept, err := loadCloneMarker(s.dir)
	require.NoError(t, err)
	assert.Equal(t, marker, kept)
}

func TestControllerRoot_FirstEnrollmentStoresTheControllerCA(t *testing.T) {
	modes := []rootMode{bakedNone, bakedList, installPinned, tofuPinned}
	forRootModes(t, modes, func(t *testing.T, mode rootMode) {
		s := newRootSteward(t, mode)
		s.controller.registerCode = http.StatusOK

		s.startConnected(t)

		id := s.storedIdentity(t)
		assert.Equal(t, rootFingerprint(t, s.rootA), rootFingerprint(t, id.CACertPEM))
		assert.Equal(t, mode.recorded, id.TrustMode)
		if mode.pin {
			assert.Equal(t, rootFingerprint(t, s.rootA), id.CAPinFingerprint)
		}
	})

	t.Run("a root that is not on the baked list", func(t *testing.T) {
		s := newRootSteward(t, bakedList)
		s.useRootB(t)
		s.controller.registerCode = http.StatusOK
		require.Error(t, s.start(t))
		assert.Equal(t, int32(1), s.controller.registers.Load())
		assert.NoFileExists(t, filepath.Join(s.dir, identityFileName))
	})
}

// prepareForNewEnrollment runs prepare-image on the certificate store of s.
func prepareForNewEnrollment(t *testing.T, s *rootSteward) {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "registration-token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(prepareImageTestToken+"\n"), 0o600))
	img := &enrolledImage{certStoreDir: s.dir, svc: &serviceStandIn{definitionPath: tokenFile, elevated: true}}
	_, err := img.run(t, prepareImageOptions{Yes: true})
	require.NoError(t, err)
}

// moveToRootB points the steward at a controller that is wholly under another
// root, which is installed the way the mode uses it. It returns the controller.
func moveToRootB(t *testing.T, s *rootSteward) *rootSteward {
	t.Helper()
	controller := newReadmitTestController(t, "issue")
	h, address, _ := newLifecycleServerOn(t, controller, 3*time.Hour)
	controller.serveTLS(t)
	controller.transportAddress = address
	controller.registerCode = http.StatusOK
	h.dir, h.ks = s.dir, newReadmitKeyStore(t)
	controller.stewardID = h.ks.DeviceID()
	b := &rootSteward{lifecycleHarness: h, mode: s.mode, rootA: s.rootA, sink: s.sink}
	trustHTTPSRoot(t, controller.caPEM)
	if s.mode.source == trustSourceInstallPinned {
		b.installCA = controller.caPEM
	}
	if s.mode.list {
		setBaked(t, rootFingerprint(t, controller.caPEM))
	}
	return b
}

func TestControllerRoot_NewEnrollmentAfterPrepareImage(t *testing.T) {
	modes := []rootMode{bakedNone, bakedList, installPinned, tofuPinned}
	forRootModes(t, modes, func(t *testing.T, mode rootMode) {
		for _, withMarker := range []bool{false, true} {
			name := "enrolled"
			if withMarker {
				name = "enrolled with a clone marker"
			}
			t.Run(name, func(t *testing.T) {
				a := newEnrolledSteward(t, mode)
				b := moveToRootB(t, a)

				before := storeFiles(t, b.dir)
				err := b.start(t)
				if mode.source == trustSourceInstallPinned {
					require.ErrorContains(t, err, "re-pin requires wipe", "the installed CA is not the recorded one")
				} else {
					require.ErrorIs(t, err, registration.ErrControllerRootRefused)
				}
				assert.Equal(t, before, storeFiles(t, b.dir))
				assert.Zero(t, b.controller.registers.Load())

				if withMarker {
					require.NoError(t, saveCloneMarker(b.dir, "steward-earlier"))
				}
				prepareForNewEnrollment(t, b)
				if mode.source == trustSourceTOFU {
					require.NoError(t, os.Remove(platformCACertPath()))
				}

				b.startConnected(t)

				assert.Equal(t, int32(1), b.controller.registers.Load())
				assert.Equal(t, rootFingerprint(t, b.controller.caPEM), rootFingerprint(t, b.storedIdentity(t).CACertPEM))
			})
		}
	})
}

func TestControllerRoot_ReadmissionThatCannotBeStoredSaysSo(t *testing.T) {
	requireNotStored := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, errReadmittedIdentityNotStored)
		assert.NotContains(t, err.Error(), "identity stored")
	}

	t.Run("the platform CA file holds another CA", func(t *testing.T) {
		s := newEnrolledSteward(t, tofuPinned)
		mgrB, _ := newPooledCA(t)
		require.NoError(t, os.Remove(platformCACertPath()))
		require.NoError(t, os.WriteFile(platformCACertPath(), []byte(caCertOf(t, mgrB)), 0o444))
		before := storeFiles(t, s.dir)

		requireNotStored(t, s.start(t))

		assert.Equal(t, before, storeFiles(t, s.dir))
		assert.Equal(t, 1, s.completes())
	})

	t.Run("the identity file cannot be written and the connect fails", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, identityFileName, "occupied"), 0o700))
		blockTLSCredentialSources(t, dir)
		controller := newReadmitTestController(t, "issue")
		id := &StewardIdentity{StewardID: "steward-q", TenantID: "tenant-q", TransportAddress: "127.0.0.1:1",
			ServerCertPEM: "server", CACertPEM: controller.caPEM}

		err := readmit(t, controller, dir, id, newReadmitKeyStore(t))

		requireNotStored(t, err)
		assert.Contains(t, err.Error(), errNoTLSMaterial)
	})
}

func TestControllerRoot_RecordedRoot(t *testing.T) {
	mgrA, _ := newPooledCA(t)
	mgrB, _ := newPooledCA(t)
	caA, caB := caCertOf(t, mgrA), caCertOf(t, mgrB)
	fpA, fpB := rootFingerprint(t, caA), rootFingerprint(t, caB)

	storeIdentity := func(t *testing.T, id StewardIdentity) string {
		dir := t.TempDir()
		require.NoError(t, saveIdentity(dir, id))
		return dir
	}
	load := func(t *testing.T, dir string) *controllerRoot {
		t.Helper()
		root, err := loadControllerRoot(dir, trustSourceCompileBaked, "")
		require.NoError(t, err)
		require.NotNil(t, root)
		return root
	}

	t.Run("identity with a pin and a CA", func(t *testing.T) {
		root := load(t, storeIdentity(t, StewardIdentity{StewardID: "s", TrustMode: "install-pinned", CACertPEM: caA, CAPinFingerprint: fpA}))
		assert.Equal(t, fpA, root.fingerprint)
		assert.Equal(t, trustSourceInstallPinned, root.mode)
		assert.True(t, root.consistent)
		assert.False(t, root.rekeyed)
	})

	t.Run("a pin that differs from the CA", func(t *testing.T) {
		root := load(t, storeIdentity(t, StewardIdentity{StewardID: "s", CACertPEM: caA, CAPinFingerprint: fpB}))
		assert.Equal(t, fpB, root.fingerprint)
		assert.False(t, root.consistent)
	})

	t.Run("identity without a steward ID", func(t *testing.T) {
		data, err := json.Marshal(map[string]string{"ca_cert_pem": caA})
		require.NoError(t, err)
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, identityFileName), data, 0o600))
		assert.Equal(t, fpA, load(t, dir).fingerprint)
	})

	t.Run("a damaged pin leaves the CA", func(t *testing.T) {
		dir := storeIdentity(t, StewardIdentity{StewardID: "s", TrustMode: "tofu", CACertPEM: caA, CAPinFingerprint: "damaged"})
		m := withPinnedRoot(dir, cloneMarker{CloneOf: "s"})
		assert.Equal(t, fpA, m.PinnedRoot)
		assert.Equal(t, "tofu", m.TrustMode)
	})

	t.Run("a marker without a root", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, saveCloneMarkerDetail(dir, cloneMarker{CloneOf: "s"}))
		root := load(t, dir)
		assert.True(t, root.rekeyed)
		assert.Empty(t, root.fingerprint)
		assert.True(t, root.consistent)
	})

	t.Run("a marker keeps the root over a re-key", func(t *testing.T) {
		dir := storeIdentity(t, StewardIdentity{StewardID: "s", TrustMode: "install-pinned", CACertPEM: caA, CAPinFingerprint: fpA})
		ks := newReadmitKeyStore(t)
		require.NoError(t, beginBrokenTrust(context.Background(), dir, "s", ks))
		require.NoFileExists(t, filepath.Join(dir, identityFileName))
		require.NoError(t, beginBrokenTrust(context.Background(), dir, "s", ks))

		root := load(t, dir)
		assert.True(t, root.rekeyed)
		assert.Equal(t, fpA, root.fingerprint)
		assert.Equal(t, trustSourceInstallPinned, root.mode)
	})

	t.Run("nothing recorded", func(t *testing.T) {
		root, err := loadControllerRoot(t.TempDir(), trustSourceCompileBaked, "")
		require.NoError(t, err)
		assert.Nil(t, root)
	})
}

func TestControllerRoot_CarriedPinOfACompileBakedIdentity(t *testing.T) {
	mgrA, _ := newPooledCA(t)
	mgrB, _ := newPooledCA(t)
	caA, caB := caCertOf(t, mgrA), caCertOf(t, mgrB)
	fpA := rootFingerprint(t, caA)
	setBaked(t, fpA+","+rootFingerprint(t, caB))

	for name, tc := range map[string]struct{ accepted, wantPin string }{
		"the accepted root is the pinned one": {accepted: caA, wantPin: fpA},
		"the accepted root is another listed": {accepted: caB},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, saveIdentity(dir, StewardIdentity{StewardID: "s", TransportAddress: "127.0.0.1:1", TrustMode: "compile-baked", CACertPEM: caA, CAPinFingerprint: fpA}))
			reg := &approvedRegistration{StewardID: "s", TransportAddress: "127.0.0.1:1", ClientKey: "key", CACert: tc.accepted}

			stored, err := persistApprovedRegistration(reg, dir, trustSourceCompileBaked, "", fpA, logging.NewLogger("error"))

			require.NoError(t, err)
			require.True(t, stored)
			id, err := loadIdentity(dir)
			require.NoError(t, err)
			assert.Equal(t, tc.wantPin, id.CAPinFingerprint)
			assert.Equal(t, rootFingerprint(t, tc.accepted), rootFingerprint(t, id.CACertPEM))
		})
	}
}

func TestControllerRoot_InstallerCAIsTheRootWhenNothingIsRecorded(t *testing.T) {
	mgrA, _ := newPooledCA(t)
	mgrB, _ := newPooledCA(t)
	caA := caCertOf(t, mgrA)
	setBaked(t, "")
	root := newControllerRoot(rootRecord{}, trustSourceCompileBaked, caA)

	require.NoError(t, root.acceptRegistration(caA))
	require.ErrorIs(t, root.acceptRegistration(caCertOf(t, mgrB)), registration.ErrControllerRootRefused)
}

func TestControllerRoot_ReKeyRecordsTheRootBeforeTheKeyChanges(t *testing.T) {
	mgrA, _ := newPooledCA(t)
	caA := caCertOf(t, mgrA)
	fpA := rootFingerprint(t, caA)

	t.Run("the key cannot be regenerated", func(t *testing.T) {
		dir, keyDir := t.TempDir(), t.TempDir()
		require.NoError(t, saveIdentity(dir, StewardIdentity{StewardID: "s", TrustMode: "tofu", CACertPEM: caA, CAPinFingerprint: fpA}))
		marker := cloneMarker{CloneOf: "s", Reason: cloneReasonBrokenTrust, Rekey: true}
		require.NoError(t, saveCloneMarkerDetail(dir, marker))
		ks, err := identity.NewFileKeyStoreForTesting(keyDir)
		require.NoError(t, err)
		// A directory at the key file's path: the new key cannot be written.
		require.NoError(t, os.MkdirAll(filepath.Join(keyDir, "device_identity.enc", "occupied"), 0o700))

		require.ErrorContains(t, completeBrokenTrustRekey(context.Background(), dir, marker, ks), "regenerate device key")

		saved, err := loadCloneMarker(dir)
		require.NoError(t, err)
		require.NotNil(t, saved)
		assert.Equal(t, fpA, saved.PinnedRoot)
		assert.Equal(t, "tofu", saved.TrustMode)
		assert.True(t, saved.Rekey)
		assert.FileExists(t, filepath.Join(dir, identityFileName))
	})

	t.Run("a damaged root in the marker is not carried on", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, saveIdentity(dir, StewardIdentity{StewardID: "s", TrustMode: "compile-baked", CACertPEM: "damaged"}))
		require.NoError(t, saveCloneMarkerDetail(dir, cloneMarker{CloneOf: "s", PinnedRoot: "zz", TrustMode: "tofu"}))

		m := withPinnedRoot(dir, cloneMarker{CloneOf: "s"})

		assert.Empty(t, m.PinnedRoot)
		assert.Equal(t, "compile-baked", m.TrustMode)
	})

	t.Run("a marker field of another type", func(t *testing.T) {
		dir := t.TempDir()
		data, err := json.Marshal(map[string]any{"clone_of": 5, "pinned_root": fpA, "trust_mode": "tofu"})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, cloneMarkerFileName), data, 0o600))

		m := withPinnedRoot(dir, cloneMarker{CloneOf: "s"})

		assert.Equal(t, fpA, m.PinnedRoot)
		assert.Equal(t, "tofu", m.TrustMode)
	})
}
