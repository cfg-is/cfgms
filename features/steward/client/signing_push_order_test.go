// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package client

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/steward/commands"
	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// streamHarness is a pushWaitHarness whose commands arrive through the control plane
// stream, so that they carry the order in which they were sent.
type streamHarness struct {
	*pushWaitHarness
	stopReceiving context.CancelFunc

	mu   sync.Mutex
	cmds map[string]*streamedCommand
}

// streamedCommand follows the goroutine that the provider starts for one command.
type streamedCommand struct {
	entered chan struct{} // closed when the goroutine runs
	letGo   func()        // lets it into the receive path
	pass    chan struct{}
	checks  atomic.Int32
	done    chan error
}

func newStreamHarness(t *testing.T) *streamHarness {
	t.Helper()
	s := &streamHarness{pushWaitHarness: newPushWaitHarness(t), cmds: map[string]*streamedCommand{}}
	t.Cleanup(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.cmds {
			c.letGo()
		}
	})
	return s
}

// subscribe hands the received commands to the receive path, as Connect does.
func (s *streamHarness) subscribe(t *testing.T) {
	t.Helper()
	receiving, stop := context.WithCancel(context.Background())
	s.stopReceiving = stop
	t.Cleanup(stop)
	require.NoError(t, s.steward.SubscribeCommands(context.Background(), "test-steward", func(_ context.Context, sc *cpTypes.SignedCommand) error {
		cmd := s.command(sc.Command.ID)
		close(cmd.entered)
		<-cmd.pass
		err := s.c.receiveCommand(receiving, sc, func(ctx context.Context, sc *cpTypes.SignedCommand) error {
			cmd.checks.Add(1)
			return s.handler.HandleCommand(ctx, sc)
		})
		cmd.done <- err
		return err
	}))
}

func (s *streamHarness) command(id string) *streamedCommand {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.cmds[id]; ok {
		return c
	}
	c := &streamedCommand{entered: make(chan struct{}), pass: make(chan struct{}), done: make(chan error, 1)}
	c.letGo = sync.OnceFunc(func() { close(c.pass) })
	s.cmds[id] = c
	return c
}

func (s *streamHarness) send(t *testing.T, sc *cpTypes.SignedCommand) *streamedCommand {
	t.Helper()
	c := s.command(sc.Command.ID)
	c.letGo()
	require.NoError(t, s.controller.SendCommand(context.Background(), sc))
	return c
}

// sendHeld sends sc and holds its goroutine before the receive path until letGo.
func (s *streamHarness) sendHeld(t *testing.T, sc *cpTypes.SignedCommand) *streamedCommand {
	t.Helper()
	c := s.command(sc.Command.ID)
	require.NoError(t, s.controller.SendCommand(context.Background(), sc))
	return c
}

// awaitSettled returns when c waits as the n-th command or has been refused or accepted.
// It does not fail on the second one, so that a lost order shows as a refused push.
func (s *streamHarness) awaitSettled(t *testing.T, c *streamedCommand, n int) {
	t.Helper()
	require.Eventually(t, func() bool { return s.waiting() == n || len(c.done) == 1 }, pushWaitTimeout, time.Millisecond)
}

func (s *streamHarness) awaitSave(t *testing.T) {
	t.Helper()
	select {
	case <-s.saving:
	case <-time.After(pushWaitTimeout):
		t.Fatal("the push never reached the identity save")
	}
}

// recordSyncs makes the steward run sync commands and returns the IDs that ran.
func (s *streamHarness) recordSyncs() <-chan string {
	ran := make(chan string, 16)
	s.handler.RegisterHandler(cpTypes.CommandSyncConfig, func(_ context.Context, cmd *cpTypes.Command) error {
		ran <- cmd.ID
		return nil
	})
	return ran
}

func requireRan(t *testing.T, ran <-chan string, want string) {
	t.Helper()
	select {
	case id := <-ran:
		require.Equal(t, want, id)
	case <-time.After(pushWaitTimeout):
		t.Fatalf("command %s did not run", want)
	}
}

// observedVerifier is the steward's own verifier with a look at the moment a check fails.
type observedVerifier struct {
	signature.Verifier
	onFailure func()
	failures  atomic.Int32
}

func (v *observedVerifier) Verify(data []byte, sig *signature.ConfigSignature) error {
	err := v.Verifier.Verify(data, sig)
	if err != nil {
		v.failures.Add(1)
		v.onFailure()
	}
	return err
}

func withTerm(t *testing.T, signer *cfgcert.Certificate, id string, pushed *cfgcert.Certificate, term uint64) *cpTypes.SignedCommand {
	t.Helper()
	cmd := pushCmd(id, map[string]interface{}{"cert_pem": b64(pushed.CertificatePEM)})
	cmd.Term = term
	return signedBy(t, signer, cmd)
}

func TestSigningPushOrder_SecondPushOvertakesFirst(t *testing.T) {
	s := newStreamHarness(t)
	s.release()
	s.subscribe(t)

	first := s.sendHeld(t, signedPush(t, s.certA, "push-b", s.certB))
	second := s.send(t, signedPush(t, s.certB, "push-c", s.certC))
	s.awaitSettled(t, second, 1)
	first.letGo()

	require.NoError(t, result(t, first.done))
	require.NoError(t, result(t, second.done))
	s.handler.Wait()
	s.requireTrustSet(t, s.certA, s.certB, s.certC)
	s.requireNoRejection(t)
	assert.EqualValues(t, 1, second.checks.Load(), "a push is checked only when its turn has come")
	assert.Zero(t, s.waiting())
}

func TestSigningPushOrder_ThirdPushOvertakesSecond(t *testing.T) {
	s := newStreamHarness(t)
	s.subscribe(t)

	first := s.send(t, signedPush(t, s.certA, "push-b", s.certB))
	s.awaitSave(t)
	second := s.sendHeld(t, signedPush(t, s.certB, "push-c", s.certC))
	third := s.send(t, signedPush(t, s.certC, "push-d", s.certD))
	s.awaitSettled(t, third, 1)
	second.letGo()
	s.awaitSettled(t, second, 2)
	s.release()

	for _, c := range []*streamedCommand{first, second, third} {
		require.NoError(t, result(t, c.done))
	}
	s.handler.Wait()
	s.requireTrustSet(t, s.certA, s.certB, s.certC, s.certD)
	s.requireNoRejection(t)
	assert.Zero(t, s.waiting())
}

func TestSigningPushOrder_BurstIsAlwaysApplied(t *testing.T) {
	const repetitions = 50
	certs := testPushCerts(t).certs
	for _, pushes := range []int{2, 3} {
		for i := range repetitions {
			t.Run(fmt.Sprintf("%d pushes/%d", pushes, i), func(t *testing.T) {
				s := newStreamHarness(t)
				s.release()
				s.subscribe(t)

				var burst []*cpTypes.SignedCommand
				for n := range pushes {
					burst = append(burst, signedPush(t, certs[n], fmt.Sprintf("push-%d", n), certs[n+1]))
				}
				var sent []*streamedCommand
				for _, sc := range burst {
					sent = append(sent, s.send(t, sc))
				}
				for _, c := range sent {
					require.NoError(t, result(t, c.done))
				}
				s.handler.Wait()
				s.requireTrustSet(t, certs[:pushes+1]...)
				assert.Zero(t, s.waiting())
			})
		}
	}
}

func TestSigningPushOrder_CommandAfterPushIsNotRefusedBeforeIt(t *testing.T) {
	s := newStreamHarness(t)
	s.release()
	ran := s.recordSyncs()
	s.subscribe(t)

	push := s.sendHeld(t, signedPush(t, s.certA, "push-b", s.certB))
	overtaking := s.send(t, signedBy(t, s.certB, syncCommand("sync-b", 0)))
	s.awaitSettled(t, overtaking, 1)
	requireStillPending(t, overtaking.done)

	verifies := s.send(t, signedBy(t, s.certA, syncCommand("sync-a", 0)))
	require.NoError(t, result(t, verifies.done))
	requireRan(t, ran, "sync-a")
	assert.Equal(t, 1, s.waiting())

	push.letGo()
	require.NoError(t, result(t, push.done))
	require.NoError(t, result(t, overtaking.done))
	requireRan(t, ran, "sync-b")
	s.handler.Wait()
	assert.Empty(t, ran, "the command must run once")
	s.requireNoRejection(t)
	assert.Zero(t, s.waiting())
}

func TestSigningPushOrder_LimitsHold(t *testing.T) {
	// holdFirst sends a push that stays in its identity save.
	holdFirst := func(t *testing.T, limit time.Duration) *streamHarness {
		s := newStreamHarness(t)
		s.c.signingPushWait = limit
		s.subscribe(t)
		s.send(t, signedPush(t, s.certA, "push-b", s.certB))
		s.awaitSave(t)
		return s
	}

	t.Run("time limit", func(t *testing.T) {
		const limit = 100 * time.Millisecond
		s := holdFirst(t, limit)

		start := time.Now()
		refused := s.send(t, signedPush(t, s.certB, "push-c", s.certC))
		require.ErrorIs(t, result(t, refused.done), commands.ErrUnauthenticatedCommand)
		assert.GreaterOrEqual(t, time.Since(start), limit)
		assert.EqualValues(t, 1, refused.checks.Load())
		s.requireRejection(t, "push-c", rejectionUnauthenticated)

		start = time.Now()
		command := s.send(t, signedBy(t, s.certB, syncCommand("sync-b", 0)))
		require.ErrorIs(t, result(t, command.done), commands.ErrUnauthenticatedCommand)
		assert.GreaterOrEqual(t, time.Since(start), limit)
		assert.EqualValues(t, 1, command.checks.Load(), "no push has changed the trust set")
		s.requireRejection(t, "sync-b", rejectionUnauthenticated)

		start = time.Now()
		accepted := s.send(t, signedPush(t, s.certA, "push-d", s.certD))
		require.NoError(t, result(t, accepted.done))
		assert.GreaterOrEqual(t, time.Since(start), limit)
		assert.EqualValues(t, 1, accepted.checks.Load())
		assert.Zero(t, s.waiting())
	})

	// The first push is applied and the second one stays open: a command signed with the
	// first one's certificate is accepted at the time limit, not refused.
	t.Run("time limit after a push was applied", func(t *testing.T) {
		s := holdFirst(t, 3*time.Second)
		s.recordSyncs()
		s.send(t, signedPush(t, s.certA, "push-c", s.certC))
		s.requireWaiting(t, 1)
		command := s.send(t, signedBy(t, s.certB, syncCommand("sync-b", 0)))
		s.requireWaiting(t, 2)
		s.saveOne <- struct{}{}
		s.awaitSave(t)
		requireStillPending(t, command.done)

		require.NoError(t, result(t, command.done))
		assert.EqualValues(t, 2, command.checks.Load())
		s.requireNoRejection(t)
		assert.Zero(t, s.waiting())
	})

	t.Run("waiting commands", func(t *testing.T) {
		s := holdFirst(t, time.Hour)
		s.recordSyncs()
		var waiting []*streamedCommand
		for i := range maxSigningPushWaiters / 2 {
			waiting = append(waiting,
				s.send(t, signedPush(t, s.certA, fmt.Sprintf("push-c-%d", i), s.certC)),
				s.send(t, signedBy(t, s.certB, syncCommand(fmt.Sprintf("sync-b-%d", i), 0))))
		}
		s.requireWaiting(t, maxSigningPushWaiters)

		refused := s.send(t, signedPush(t, s.certB, "push-d", s.certD))
		require.ErrorIs(t, result(t, refused.done), commands.ErrUnauthenticatedCommand)
		assert.EqualValues(t, 1, refused.checks.Load())
		s.requireRejection(t, "push-d", rejectionUnauthenticated)
		command := s.send(t, signedBy(t, s.certB, syncCommand("sync-b", 0)))
		require.ErrorIs(t, result(t, command.done), commands.ErrUnauthenticatedCommand)
		s.requireRejection(t, "sync-b", rejectionUnauthenticated)
		assert.Equal(t, maxSigningPushWaiters, s.waiting())

		s.release()
		for _, c := range waiting {
			require.NoError(t, result(t, c.done))
		}
		assert.Zero(t, s.waiting())
	})

	t.Run("receive context cancelled", func(t *testing.T) {
		s := holdFirst(t, time.Hour)
		push := s.send(t, signedPush(t, s.certA, "push-c", s.certC))
		s.requireWaiting(t, 1)
		command := s.send(t, signedBy(t, s.certB, syncCommand("sync-b", 0)))
		s.requireWaiting(t, 2)

		s.stopReceiving()
		require.ErrorIs(t, result(t, push.done), commands.ErrUnauthenticatedCommand)
		require.ErrorIs(t, result(t, command.done), commands.ErrUnauthenticatedCommand)
		assert.Zero(t, push.checks.Load(), "a push whose turn never came must not be applied")
		assert.Zero(t, s.waiting())
	})
}

// The time limit is an hour here: a push that waited for it would fail the test.
func TestSigningPushOrder_RefusedPushFreesItsPlace(t *testing.T) {

	t.Run("bad signature", func(t *testing.T) {
		s := newStreamHarness(t)
		s.c.signingPushWait = time.Hour
		s.release()

		// The error of an earlier refusal shows whether a push is in progress now.
		var handlerState *commands.SignatureCheckError
		require.ErrorAs(t, s.handler.HandleCommand(context.Background(), badlySigned(t, "probe", 0)), &handlerState)
		during := &observedVerifier{Verifier: s.c.buildVerifierOnDemand(), onFailure: func() {
			inProgress, _ := handlerState.SigningPush()
			assert.Nil(t, inProgress, "a badly signed push must never count as in progress")
		}}
		s.handler.UpdateVerifier(during)
		s.subscribe(t)

		bad := s.sendHeld(t, signedPush(t, s.certC, "bad", s.certC))
		good := s.send(t, signedPush(t, s.certA, "push-b", s.certB))
		s.requireWaiting(t, 1)
		bad.letGo()

		require.ErrorIs(t, result(t, bad.done), commands.ErrUnauthenticatedCommand)
		require.NoError(t, result(t, good.done))
		s.handler.Wait()
		s.requireTrustSet(t, s.certA, s.certB)
		s.requireRejection(t, "bad", rejectionUnauthenticated)
		assert.EqualValues(t, 1, during.failures.Load())
		assert.EqualValues(t, 1, bad.checks.Load())
		assert.Zero(t, s.waiting())
	})

	t.Run("term fence", func(t *testing.T) {
		s := newStreamHarness(t)
		s.c.signingPushWait = time.Hour
		s.release()
		ran := s.recordSyncs()
		s.subscribe(t)
		require.NoError(t, result(t, s.send(t, signedBy(t, s.certA, syncCommand("seed", 5))).done))
		requireRan(t, ran, "seed")

		fenced := s.sendHeld(t, withTerm(t, s.certA, "fenced", s.certC, 3))
		good := s.send(t, withTerm(t, s.certA, "push-b", s.certB, 5))
		s.requireWaiting(t, 1)
		fenced.letGo()

		require.ErrorIs(t, result(t, fenced.done), ErrCommandTermFenced)
		require.NoError(t, result(t, good.done))
		s.handler.Wait()
		s.requireTrustSet(t, s.certA, s.certB)
		s.requireRejection(t, "fenced", rejectionTermFenced)
		assert.Zero(t, s.waiting())
	})
}

// The report can take as long as the control channel is slow, so a later push must not
// wait for it.
func TestSigningPushOrder_RefusedPushEndsItsPlaceBeforeTheReport(t *testing.T) {
	h := newPushWaitHarness(t)
	sc := signedPush(t, h.certC, "bad", h.certC)
	ended := 0
	sc.Position = cpTypes.NewStreamPosition(nil, func() {
		ended++
		assert.Empty(t, h.responses)
	})

	require.ErrorIs(t, h.c.receiveCommand(context.Background(), sc, h.handler.HandleCommand), commands.ErrUnauthenticatedCommand)
	assert.Equal(t, 1, ended)
	h.requireRejection(t, "bad", rejectionUnauthenticated)
}

func TestSigningPushOrder_WaitingPushDoesNotFenceOthers(t *testing.T) {
	s := newStreamHarness(t)
	ran := s.recordSyncs()
	s.subscribe(t)
	require.NoError(t, result(t, s.send(t, signedBy(t, s.certA, syncCommand("seed", 5))).done))
	requireRan(t, ran, "seed")

	s.send(t, withTerm(t, s.certA, "push-b", s.certB, 5))
	s.awaitSave(t)
	waiting := s.send(t, withTerm(t, s.certB, "push-c", s.certC, 9))
	s.requireWaiting(t, 1)
	bad := s.send(t, badlySigned(t, "bad", 1<<60))
	s.requireWaiting(t, 2)

	legit := s.send(t, signedBy(t, s.certA, syncCommand("legit", 5)))
	require.NoError(t, result(t, legit.done))
	requireRan(t, ran, "legit")
	requireStillPending(t, waiting.done)

	s.release()
	require.NoError(t, result(t, waiting.done))
	require.ErrorIs(t, result(t, bad.done), commands.ErrUnauthenticatedCommand)
	s.handler.Wait()
	s.requireTrustSet(t, s.certA, s.certB, s.certC)
}

func TestSigningPushOrder_HeldBeforeSubscribe(t *testing.T) {
	s := newStreamHarness(t)
	s.release()
	first := s.sendHeld(t, signedPush(t, s.certA, "push-b", s.certB))
	second := s.send(t, signedPush(t, s.certB, "push-c", s.certC))

	s.subscribe(t)
	select {
	case <-first.entered:
	case <-time.After(pushWaitTimeout):
		t.Fatal("the held pushes were not handed over")
	}
	third := s.send(t, signedPush(t, s.certC, "push-d", s.certD))
	first.letGo()

	for _, c := range []*streamedCommand{first, second, third} {
		require.NoError(t, result(t, c.done))
	}
	s.handler.Wait()
	s.requireTrustSet(t, s.certA, s.certB, s.certC, s.certD)
	s.requireNoRejection(t)
	assert.Zero(t, s.waiting())
}

// The control plane drops commands from the moment the steward is report-only, but these
// were received before.
func TestSigningPushOrder_WaitingCommandsAreRefusedInReportOnly(t *testing.T) {
	s := newStreamHarness(t)
	ran := s.recordSyncs()
	s.subscribe(t)
	s.send(t, signedPush(t, s.certA, "push-b", s.certB))
	s.awaitSave(t)
	push := s.send(t, signedPush(t, s.certA, "push-c", s.certC))
	s.requireWaiting(t, 1)
	command := s.send(t, signedBy(t, s.certB, syncCommand("sync-b", 0)))
	s.requireWaiting(t, 2)

	s.c.EnterReportOnly("test", "test")
	s.release()
	require.ErrorIs(t, result(t, push.done), commands.ErrUnauthenticatedCommand)
	require.ErrorIs(t, result(t, command.done), commands.ErrUnauthenticatedCommand)
	s.handler.Wait()
	assert.Zero(t, push.checks.Load())
	assert.Empty(t, ran)
	s.requireTrustSet(t, s.certA, s.certB)
}

// Held commands are handed over one at a time, so a command can stay behind a waiting push
// without a wait of its own.
func TestSigningPushOrder_CommandHeldBehindWaitingPushDoesNotRunAfterTheStop(t *testing.T) {
	for name, stop := range map[string]func(*streamHarness){
		"report-only":     func(s *streamHarness) { s.c.EnterReportOnly("test", "test") },
		"receiving ended": func(s *streamHarness) { s.stopReceiving() },
	} {
		t.Run(name, func(t *testing.T) {
			s := newStreamHarness(t)
			ran := s.recordSyncs()
			s.send(t, signedPush(t, s.certA, "push-b", s.certB))
			waiting := s.send(t, signedPush(t, s.certA, "push-c", s.certC))
			behind := s.send(t, signedBy(t, s.certA, syncCommand("sync-a", 0)))
			s.subscribe(t)
			s.awaitSave(t)
			s.requireWaiting(t, 1)

			stop(s)
			s.release()
			require.ErrorIs(t, result(t, waiting.done), commands.ErrUnauthenticatedCommand)
			require.ErrorIs(t, result(t, behind.done), commands.ErrUnauthenticatedCommand)
			s.handler.Wait()
			assert.Empty(t, ran)
			s.requireTrustSet(t, s.certA, s.certB)
		})
	}
}
