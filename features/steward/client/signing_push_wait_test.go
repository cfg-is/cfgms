// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package client

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/steward/commands"
	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// pushWaitTimeout bounds each step that is expected to happen. No test waits it out.
const pushWaitTimeout = 20 * time.Second

// pushWaitHarness is a steward that trusts certA, with its real command handler and
// a file-backed identity save that stays open until release is called.
type pushWaitHarness struct {
	c          *TransportClient
	handler    *commands.Handler
	controller *memory.Provider // the controller side of the control plane
	steward    *memory.Provider // the steward side
	responses  chan *cpTypes.Response

	certA, certB, certC, certD *cfgcert.Certificate

	saving  chan struct{} // receives one value each time a save starts
	release func()
	saveOne chan struct{} // lets one held save finish
	dir     string
}

// pushCerts is a CA with signing certificates.
type pushCerts struct {
	caPEM []byte
	certs [4]*cfgcert.Certificate
}

var sharedPushCerts struct {
	mu sync.Mutex
	p  *pushCerts
}

// testPushCerts generates the certificates once for all tests: the RSA keys take most of
// a test's time, and no test changes a certificate.
func testPushCerts(t *testing.T) *pushCerts {
	t.Helper()
	sharedPushCerts.mu.Lock()
	defer sharedPushCerts.mu.Unlock()
	if sharedPushCerts.p == nil {
		sharedPushCerts.p = generatePushCerts(t)
	}
	return sharedPushCerts.p
}

func generatePushCerts(t *testing.T) *pushCerts {
	t.Helper()
	ca := newTestCA(t)
	caPEM, err := ca.GetCACertificate()
	require.NoError(t, err)
	p := &pushCerts{caPEM: caPEM}
	for i := range p.certs {
		p.certs[i], err = ca.GenerateSigningCertificate(&cfgcert.SigningCertConfig{CommonName: "s", ValidityDays: 1, KeySize: 2048})
		require.NoError(t, err)
	}
	return p
}

func newPushWaitHarness(t *testing.T) *pushWaitHarness {
	t.Helper()
	p := testPushCerts(t)
	h := &pushWaitHarness{
		certA: p.certs[0], certB: p.certs[1], certC: p.certs[2], certD: p.certs[3],
		saving: make(chan struct{}, 16), saveOne: make(chan struct{}),
		dir: t.TempDir(),
	}

	held := make(chan struct{})
	var released atomic.Bool
	h.release = func() {
		if released.CompareAndSwap(false, true) {
			close(held)
		}
	}
	save := fileBackedTrustPersist(t, h.dir)

	var err error
	h.c, err = NewTransportClient(&TransportConfig{
		ControllerURL:   "localhost:4433",
		CACertPEM:       string(p.caPEM),
		SigningCertPEMs: []string{string(h.certA.CertificatePEM)},
		Logger:          newTestLogger(t),
		IdentityPersistFunc: func(pems []string, at *time.Time) error {
			h.saving <- struct{}{}
			select {
			case <-held:
			case <-h.saveOne:
			}
			return save(pems, at)
		},
	})
	require.NoError(t, err)
	h.controller, h.steward, h.responses = newInProcessControlPlane(t, "test-steward")

	h.handler, err = h.c.setupCommandHandler(context.Background(), "test-steward")
	require.NoError(t, err)
	h.c.mu.Lock()
	h.c.stewardID = "test-steward"
	h.c.controlPlane = h.steward
	h.c.commandHandler = h.handler
	h.c.mu.Unlock()
	t.Cleanup(func() {
		h.release()
		h.handler.Wait()
	})
	return h
}

// signedBy signs cmd with crt over the v2 payload, which covers the term.
func signedBy(t *testing.T, crt *cfgcert.Certificate, cmd *cpTypes.Command) *cpTypes.SignedCommand {
	t.Helper()
	signer, err := signature.NewSigner(&signature.SignerConfig{PrivateKeyPEM: crt.PrivateKeyPEM, CertificatePEM: crt.CertificatePEM})
	require.NoError(t, err)
	cmd.SigningPayloadVersion = cpTypes.SigningPayloadV2
	raw := cpTypes.InterfaceParamsToStringMap(cmd.Params)
	b, err := cpTypes.CommandSigningBytesVersion(cmd, raw, cpTypes.SigningPayloadV2)
	require.NoError(t, err)
	sig, err := signer.Sign(b)
	require.NoError(t, err)
	return &cpTypes.SignedCommand{Command: *cmd, Signature: sig, RawParams: raw}
}

func signedPush(t *testing.T, signer *cfgcert.Certificate, id string, pushed *cfgcert.Certificate) *cpTypes.SignedCommand {
	t.Helper()
	return signedBy(t, signer, pushCmd(id, map[string]interface{}{"cert_pem": b64(pushed.CertificatePEM)}))
}

func syncCommand(id string, term uint64) *cpTypes.Command {
	return &cpTypes.Command{ID: id, Type: cpTypes.CommandSyncConfig, StewardID: "test-steward",
		Timestamp: time.Now(), Term: term, Params: map[string]interface{}{}}
}

// badlySigned returns a command signed with a certificate that no push carries.
func badlySigned(t *testing.T, id string, term uint64) *cpTypes.SignedCommand {
	t.Helper()
	other, err := newTestCA(t).GenerateSigningCertificate(&cfgcert.SigningCertConfig{CommonName: "o", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	return signedBy(t, other, syncCommand(id, term))
}

// receive runs the receive path in the background, as the control plane provider does.
func (h *pushWaitHarness) receive(ctx context.Context, sc *cpTypes.SignedCommand) <-chan error {
	done := make(chan error, 1)
	go func() { done <- h.c.receiveCommand(ctx, sc, h.handler.HandleCommand) }()
	return done
}

// holdPush starts a push of certB and returns while its identity save is held open.
func (h *pushWaitHarness) holdPush(t *testing.T) {
	t.Helper()
	require.NoError(t, h.c.receiveCommand(context.Background(), signedPush(t, h.certA, "push-b", h.certB), h.handler.HandleCommand))
	select {
	case <-h.saving:
	case <-time.After(pushWaitTimeout):
		t.Fatal("the first push never reached the identity save")
	}
}

// receiveCounted runs the receive path and returns how often it dispatched sc.
func (h *pushWaitHarness) receiveCounted(t *testing.T, sc *cpTypes.SignedCommand) (int32, error) {
	t.Helper()
	var attempts atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- h.c.receiveCommand(context.Background(), sc, func(ctx context.Context, sc *cpTypes.SignedCommand) error {
			attempts.Add(1)
			return h.handler.HandleCommand(ctx, sc)
		})
	}()
	err := result(t, done)
	return attempts.Load(), err
}

func (h *pushWaitHarness) waiting() int {
	h.c.signingPushWaiters.mu.Lock()
	defer h.c.signingPushWaiters.mu.Unlock()
	return len(h.c.signingPushWaiters.turns)
}

func (h *pushWaitHarness) requireWaiting(t *testing.T, n int) {
	t.Helper()
	require.Eventually(t, func() bool { return h.waiting() == n }, pushWaitTimeout, time.Millisecond,
		"want %d waiting commands", n)
}

func result(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(pushWaitTimeout):
		t.Fatal("the command was neither accepted nor refused")
		return nil
	}
}

func requireStillPending(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("the command must wait while the push is held, got: %v", err)
	default:
	}
}

func (h *pushWaitHarness) requireRejection(t *testing.T, id, reason string) {
	t.Helper()
	select {
	case resp := <-h.responses:
		assert.Equal(t, id, resp.CommandID)
		assert.Equal(t, reason, resp.Details["reason"])
	case <-time.After(pushWaitTimeout):
		t.Fatalf("no rejection was reported for %s", id)
	}
}

// requireNoRejection is called after every receiveCommand under test has returned:
// receiveCommand reports a rejection before it returns.
func (h *pushWaitHarness) requireNoRejection(t *testing.T) {
	t.Helper()
	select {
	case resp := <-h.responses:
		t.Fatalf("unexpected rejection of %s: %s", resp.CommandID, resp.Message)
	case <-time.After(100 * time.Millisecond):
	}
}

func (h *pushWaitHarness) requireTrustSet(t *testing.T, want ...*cfgcert.Certificate) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(h.dir, "identity.json")) // #nosec G304 -- inside t.TempDir()
	require.NoError(t, err)
	var saved struct {
		SigningCertPEMs []string `json:"signing_cert_pems"`
	}
	require.NoError(t, json.Unmarshal(raw, &saved))
	h.c.mu.RLock()
	inMemory := append([]string(nil), h.c.signingCertPEMs...)
	h.c.mu.RUnlock()

	var wantSerials []string
	for _, crt := range want {
		wantSerials = append(wantSerials, parseSerial(t, crt.CertificatePEM))
	}
	for name, pems := range map[string][]string{"in-memory": inMemory, "saved": saved.SigningCertPEMs} {
		var serials []string
		for _, p := range pems {
			serials = append(serials, parseSerial(t, []byte(p)))
		}
		assert.ElementsMatch(t, wantSerials, serials, "%s trust set", name)
	}
}

func TestReceiveCommand_SecondPushDuringFirstIsApplied(t *testing.T) {
	h := newPushWaitHarness(t)
	h.holdPush(t)

	second := h.receive(context.Background(), signedPush(t, h.certB, "push-c", h.certC))
	h.requireWaiting(t, 1)
	requireStillPending(t, second)

	h.release()
	require.NoError(t, result(t, second))
	h.handler.Wait()

	h.requireTrustSet(t, h.certA, h.certB, h.certC)
	h.requireNoRejection(t)
	assert.Zero(t, h.waiting())
}

// A command signed with the certificate of a push that itself still waits is checked
// after that push, not only after the first one.
func TestReceiveCommand_CommandSignedWithWaitingPushIsAccepted(t *testing.T) {
	h := newPushWaitHarness(t)
	var ran atomic.Int32
	h.handler.RegisterHandler(cpTypes.CommandSyncConfig, func(context.Context, *cpTypes.Command) error {
		ran.Add(1)
		return nil
	})
	h.holdPush(t)

	// The second attempt of push-c is held before it is admitted. No push is in
	// progress at that point, so only the turn order keeps the third command waiting.
	push := signedPush(t, h.certB, "push-c", h.certC)
	retrying, admit := make(chan struct{}), make(chan struct{})
	var attempts atomic.Int32
	second := make(chan error, 1)
	go func() {
		second <- h.c.receiveCommand(context.Background(), push, func(ctx context.Context, sc *cpTypes.SignedCommand) error {
			if attempts.Add(1) == 2 {
				close(retrying)
				<-admit
			}
			return h.handler.HandleCommand(ctx, sc)
		})
	}()
	h.requireWaiting(t, 1)
	third := h.receive(context.Background(), signedBy(t, h.certC, syncCommand("sync-c", 0)))
	h.requireWaiting(t, 2)

	h.saveOne <- struct{}{}
	<-retrying
	select {
	case err := <-third:
		t.Fatalf("a command behind a waiting push was checked before that push, got: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(admit)
	require.NoError(t, result(t, second))
	select {
	case <-h.saving:
	case <-time.After(pushWaitTimeout):
		t.Fatal("the second push never reached the identity save")
	}
	h.requireWaiting(t, 1)
	requireStillPending(t, third)

	h.release()
	require.NoError(t, result(t, third))
	h.handler.Wait()

	assert.EqualValues(t, 1, ran.Load())
	h.requireNoRejection(t)
	assert.Zero(t, h.waiting())
}

func TestReceiveCommand_BadSignatureDuringPushIsRefusedAfterWait(t *testing.T) {
	h := newPushWaitHarness(t)
	var ran atomic.Bool
	h.handler.RegisterHandler(cpTypes.CommandSyncConfig, func(context.Context, *cpTypes.Command) error {
		ran.Store(true)
		return nil
	})
	h.holdPush(t)

	bad := h.receive(context.Background(), badlySigned(t, "bad", 0))
	h.requireWaiting(t, 1)
	requireStillPending(t, bad)
	h.requireNoRejection(t)

	h.release()
	require.ErrorIs(t, result(t, bad), commands.ErrUnauthenticatedCommand)
	h.requireRejection(t, "bad", rejectionUnauthenticated)
	h.handler.Wait()
	assert.False(t, ran.Load(), "a refused command must not run")
	assert.Zero(t, h.waiting())
}

func TestReceiveCommand_WaitDuringPushIsBounded(t *testing.T) {
	assert.Equal(t, 10*time.Second, defaultSigningPushWait)
	assert.Equal(t, 8, maxSigningPushWaiters)

	t.Run("time limit", func(t *testing.T) {
		h := newPushWaitHarness(t)
		h.c.signingPushWait = 50 * time.Millisecond
		h.holdPush(t)

		start := time.Now()
		err := result(t, h.receive(context.Background(), badlySigned(t, "bad", 0)))
		require.ErrorIs(t, err, commands.ErrUnauthenticatedCommand)
		assert.GreaterOrEqual(t, time.Since(start), 50*time.Millisecond, "the command must wait up to the limit")
		h.requireRejection(t, "bad", rejectionUnauthenticated)
		assert.Zero(t, h.waiting())
	})

	// The second command first waits for its turn and then for the push. Both count
	// toward its one limit: a limit for each step would refuse it after twice the time.
	t.Run("time limit covers the whole wait", func(t *testing.T) {
		h := newPushWaitHarness(t)
		h.c.signingPushWait = 3 * time.Second
		h.holdPush(t)

		first := h.receive(context.Background(), badlySigned(t, "bad-1", 0))
		h.requireWaiting(t, 1)
		sc := badlySigned(t, "bad-2", 0)
		start := time.Now()
		second := h.receive(context.Background(), sc)
		require.ErrorIs(t, result(t, first), commands.ErrUnauthenticatedCommand)
		require.ErrorIs(t, result(t, second), commands.ErrUnauthenticatedCommand)
		assert.Less(t, time.Since(start), 2*h.c.signingPushWait)
		assert.Zero(t, h.waiting())
	})

	t.Run("waiting commands", func(t *testing.T) {
		h := newPushWaitHarness(t)
		h.c.signingPushWait = time.Hour
		h.holdPush(t)

		bad := badlySigned(t, "bad", 0)
		var pending []<-chan error
		for i := range maxSigningPushWaiters {
			sc := *bad
			sc.Command.ID = fmt.Sprintf("bad-%d", i)
			pending = append(pending, h.receive(context.Background(), &sc))
		}
		h.requireWaiting(t, maxSigningPushWaiters)

		require.ErrorIs(t, result(t, h.receive(context.Background(), bad)), commands.ErrUnauthenticatedCommand)
		h.requireRejection(t, "bad", rejectionUnauthenticated)
		assert.Equal(t, maxSigningPushWaiters, h.waiting())
		for _, done := range pending {
			requireStillPending(t, done)
		}

		h.release()
		for _, done := range pending {
			require.ErrorIs(t, result(t, done), commands.ErrUnauthenticatedCommand)
		}
		assert.Zero(t, h.waiting())
	})

	t.Run("context cancelled", func(t *testing.T) {
		h := newPushWaitHarness(t)
		h.c.signingPushWait = time.Hour
		h.holdPush(t)

		// The second one waits for its turn, the first one for the push.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		first := h.receive(ctx, badlySigned(t, "bad-1", 0))
		h.requireWaiting(t, 1)
		second := h.receive(ctx, badlySigned(t, "bad-2", 0))
		h.requireWaiting(t, 2)

		cancel()
		require.ErrorIs(t, result(t, first), commands.ErrUnauthenticatedCommand)
		require.ErrorIs(t, result(t, second), commands.ErrUnauthenticatedCommand)
		assert.Zero(t, h.waiting())
	})
}

// Two pushes run and only the first one is applied within the time limit. A command
// signed with its certificate is accepted: a refusal would be final.
func TestReceiveCommand_TimeLimitChecksAgainWhenAPushWasApplied(t *testing.T) {
	h := newPushWaitHarness(t)
	h.c.signingPushWait = 3 * time.Second
	h.handler.RegisterHandler(cpTypes.CommandSyncConfig, func(context.Context, *cpTypes.Command) error { return nil })
	h.holdPush(t)
	require.NoError(t, result(t, h.receive(context.Background(), signedPush(t, h.certA, "push-c", h.certC))))

	waiting := h.receive(context.Background(), signedBy(t, h.certB, syncCommand("sync-b", 0)))
	h.requireWaiting(t, 1)
	h.saveOne <- struct{}{}

	require.NoError(t, result(t, waiting))
	h.requireNoRejection(t)
	assert.Zero(t, h.waiting())
}

// Report-only drops every command, also one that was received before and waits.
func TestReceiveCommand_WaitingCommandIsRefusedInReportOnly(t *testing.T) {
	h := newPushWaitHarness(t)
	var ran atomic.Bool
	h.handler.RegisterHandler(cpTypes.CommandSyncConfig, func(context.Context, *cpTypes.Command) error {
		ran.Store(true)
		return nil
	})
	h.holdPush(t)
	waiting := h.receive(context.Background(), signedBy(t, h.certB, syncCommand("sync-b", 0)))
	h.requireWaiting(t, 1)

	h.c.EnterReportOnly("test", "test")
	h.release()
	require.ErrorIs(t, result(t, waiting), commands.ErrUnauthenticatedCommand)
	h.handler.Wait()
	assert.False(t, ran.Load())
}

func TestReceiveCommand_WaitingCommandDoesNotFenceOthers(t *testing.T) {
	h := newPushWaitHarness(t)
	ran := make(chan string, 4)
	h.handler.RegisterHandler(cpTypes.CommandSyncConfig, func(_ context.Context, cmd *cpTypes.Command) error {
		ran <- cmd.ID
		return nil
	})
	require.NoError(t, result(t, h.receive(context.Background(), signedBy(t, h.certA, syncCommand("seed", 5)))))
	require.Equal(t, "seed", <-ran)

	push := pushCmd("push-b", map[string]interface{}{"cert_pem": b64(h.certB.CertificatePEM)})
	push.Term = 5
	require.NoError(t, result(t, h.receive(context.Background(), signedBy(t, h.certA, push))))
	select {
	case <-h.saving:
	case <-time.After(pushWaitTimeout):
		t.Fatal("the push never reached the identity save")
	}

	bad := h.receive(context.Background(), badlySigned(t, "bad", 1<<60))
	h.requireWaiting(t, 1)

	require.NoError(t, result(t, h.receive(context.Background(), signedBy(t, h.certA, syncCommand("legit", 5)))))
	select {
	case id := <-ran:
		assert.Equal(t, "legit", id)
	case <-time.After(pushWaitTimeout):
		t.Fatal("the correctly signed command did not run")
	}
	requireStillPending(t, bad)

	h.release()
	require.ErrorIs(t, result(t, bad), commands.ErrUnauthenticatedCommand)
}

// A verifier that changed after the failed check read it leads to the second attempt
// at once, also when the push has already ended.
func TestReceiveCommand_VerifierChangedDuringCheckIsCheckedAgain(t *testing.T) {
	h := newPushWaitHarness(t)
	h.release()
	sc := signedBy(t, h.certB, syncCommand("sync-b", 0))

	attempts := 0
	err := h.c.receiveCommand(context.Background(), sc, func(ctx context.Context, sc *cpTypes.SignedCommand) error {
		attempts++
		err := h.handler.HandleCommand(ctx, sc)
		if attempts == 1 {
			require.Error(t, err)
			require.NoError(t, h.handler.HandleCommand(ctx, signedPush(t, h.certA, "push-b", h.certB)))
			h.handler.Wait()
		}
		return err
	})
	require.NoError(t, err)
	assert.Equal(t, 2, attempts)
}

func TestReceiveCommand_BadSignatureWithoutPushIsRefusedAtOnce(t *testing.T) {
	h := newPushWaitHarness(t)
	h.c.signingPushWait = time.Hour
	attempts, err := h.receiveCounted(t, badlySigned(t, "bad", 0))
	require.ErrorIs(t, err, commands.ErrUnauthenticatedCommand)
	assert.EqualValues(t, 1, attempts)
	h.requireRejection(t, "bad", rejectionUnauthenticated)
}

// Only a failed check of the command signature waits. Every other unauthenticated
// refusal is final during a push too, and is attempted once.
func TestReceiveCommand_OtherRefusalsDuringPushDoNotWait(t *testing.T) {
	h := newPushWaitHarness(t)
	h.c.signingPushWait = time.Hour
	h.holdPush(t)

	script := func(id string, params map[string]interface{}) *cpTypes.SignedCommand {
		cmd := syncCommand(id, 0)
		cmd.Type = cpTypes.CommandExecuteScript
		cmd.Params = params
		return signedBy(t, h.certA, cmd)
	}
	unsigned := &cpTypes.SignedCommand{Command: *syncCommand("missing-signature", 0)}
	stampedV1 := &cpTypes.SignedCommand{Command: *syncCommand("stamped-v1", 7)}

	// A well-formed operator proof whose signature does not match the content.
	signer, err := signature.NewSigner(&signature.SignerConfig{PrivateKeyPEM: h.certA.PrivateKeyPEM, CertificatePEM: h.certA.CertificatePEM})
	require.NoError(t, err)
	wrong, err := signer.Sign([]byte("other content"))
	require.NoError(t, err)

	for _, tt := range []struct {
		sc     *cpTypes.SignedCommand
		detail string // the check that refused it
	}{
		{script("library-script", map[string]interface{}{
			"script_id": "lib-1", "shell": "bash", "script_content": b64([]byte("true")),
			"signature_algorithm": "rsa-sha256", "signature_value": "AAAA", "signature_public_key": "not a key",
		}), "library script verification failed"},
		{script("operator-signature", map[string]interface{}{
			"shell": "bash", "script_content": b64([]byte("true")),
			"signature_algorithm": "rsa-sha256", "signature_value": wrong.Signature,
			"signature_public_key": string(h.certA.CertificatePEM),
			"targets":              []string{"test-steward"}, "nonce": "nonce-1",
			"expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
		}), "inline script verification failed"},
		{script("operator-proof-missing", map[string]interface{}{"shell": "bash", "script_content": b64([]byte("true"))}), ""},
		{unsigned, ""},
		{stampedV1, "stamped command signed without term coverage"},
	} {
		sc := tt.sc
		t.Run(sc.Command.ID, func(t *testing.T) {
			attempts, err := h.receiveCounted(t, sc)
			require.ErrorIs(t, err, commands.ErrUnauthenticatedCommand)
			assert.Contains(t, err.Error(), tt.detail)
			var checkErr *commands.SignatureCheckError
			assert.NotErrorAs(t, err, &checkErr)
			assert.EqualValues(t, 1, attempts)
			assert.Zero(t, h.waiting())
			h.requireRejection(t, sc.Command.ID, rejectionUnauthenticated)
		})
	}
}
