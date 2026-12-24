// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package commands_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/commands"
	stewardcommands "github.com/cfgis/cfgms/features/steward/commands"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"

	cpinterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
)

// staticTermSource implements TermSource and returns a fixed term value.
type staticTermSource struct {
	term uint64
}

func (s *staticTermSource) GetTerm() uint64 { return s.term }

// newTestPublisher creates a Publisher backed by a real memory controlplane.
// The returned client provider can be used to observe sent commands.
func newTestPublisher(t *testing.T, termSource commands.TermSource) (*commands.Publisher, *memory.Provider) {
	t.Helper()
	ctx := context.Background()

	bus := memory.NewBus()

	server := memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require.NoError(t, server.Stop(stopCtx))
	})

	client := memory.New(memory.ModeClient)
	require.NoError(t, client.Initialize(ctx, map[string]interface{}{
		"bus":        bus,
		"steward_id": "steward-test",
	}))
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require.NoError(t, client.Stop(stopCtx))
	})

	logger := logging.NewLogger("error")

	pub, err := commands.New(&commands.Config{
		ControlPlane: server,
		TermSource:   termSource,
		Logger:       logger,
	})
	require.NoError(t, err)

	return pub, client
}

// TestPublishCommand_StampsTermFromSource verifies that a configured TermSource
// causes PublishCommand to set Command.Term to the value returned by GetTerm().
func TestPublishCommand_StampsTermFromSource(t *testing.T) {
	const wantTerm uint64 = 42

	pub, client := newTestPublisher(t, &staticTermSource{term: wantTerm})

	ctx := context.Background()
	received := make(chan *types.SignedCommand, 1)
	require.NoError(t, client.SubscribeCommands(ctx, "steward-test", cpinterfaces.CommandHandler(func(_ context.Context, cmd *types.SignedCommand) error {
		received <- cmd
		return nil
	})))

	_, err := pub.PublishCommand(ctx, "steward-test", types.CommandSyncConfig, nil)
	require.NoError(t, err)

	select {
	case cmd := <-received:
		assert.Equal(t, wantTerm, cmd.Command.Term, "published command must carry the TermSource's term")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for command")
	}
}

// TestPublishCommand_ZeroTermWhenNoSource verifies that a nil TermSource leaves
// Command.Term at zero (pre-fencing behaviour, wire-compatible with old stewards).
func TestPublishCommand_ZeroTermWhenNoSource(t *testing.T) {
	pub, client := newTestPublisher(t, nil)

	ctx := context.Background()
	received := make(chan *types.SignedCommand, 1)
	require.NoError(t, client.SubscribeCommands(ctx, "steward-test", cpinterfaces.CommandHandler(func(_ context.Context, cmd *types.SignedCommand) error {
		received <- cmd
		return nil
	})))

	_, err := pub.PublishCommand(ctx, "steward-test", types.CommandSyncConfig, nil)
	require.NoError(t, err)

	select {
	case cmd := <-received:
		assert.Equal(t, uint64(0), cmd.Command.Term, "nil TermSource must leave term at zero")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for command")
	}
}

// TestPublishCommandWithSigner_StampsTerm verifies that PublishCommandWithSigner
// also stamps the term from a configured TermSource.
func TestPublishCommandWithSigner_StampsTerm(t *testing.T) {
	const wantTerm uint64 = 7

	pub, client := newTestPublisher(t, &staticTermSource{term: wantTerm})

	ctx := context.Background()
	received := make(chan *types.SignedCommand, 1)
	require.NoError(t, client.SubscribeCommands(ctx, "steward-test", cpinterfaces.CommandHandler(func(_ context.Context, cmd *types.SignedCommand) error {
		received <- cmd
		return nil
	})))

	_, err := pub.PublishCommandWithSigner(ctx, "steward-test", types.CommandSyncConfig, nil, nil)
	require.NoError(t, err)

	select {
	case cmd := <-received:
		assert.Equal(t, wantTerm, cmd.Command.Term, "PublishCommandWithSigner must carry the TermSource's term")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for command")
	}
}

// sendHookCP is a control-plane provider whose SendCommand runs a hook, so a test
// can deliver a steward event from inside the send. Every other method is
// unreachable from the publisher paths under test.
type sendHookCP struct {
	cpinterfaces.ControlPlaneProvider
	onSend func(cmd *types.SignedCommand) error
}

func (c *sendHookCP) SendCommand(_ context.Context, cmd *types.SignedCommand) error {
	return c.onSend(cmd)
}

func newSendHookPublisher(t *testing.T, onSend func(*types.SignedCommand) error) *commands.Publisher {
	t.Helper()
	return newSendHookPublisherWithLogger(t, onSend, logging.NewLogger("error"))
}

func newSendHookPublisherWithLogger(t *testing.T, onSend func(*types.SignedCommand) error, logger logging.Logger) *commands.Publisher {
	t.Helper()
	pub, err := commands.New(&commands.Config{
		ControlPlane: &sendHookCP{onSend: onSend},
		TermSource:   &staticTermSource{term: 9},
		Logger:       logger,
	})
	require.NoError(t, err)
	return pub
}

func newTestSignerAndVerifier(t *testing.T) (signature.Signer, signature.Verifier) {
	t.Helper()
	ca, err := cert.NewCA(&cert.CAConfig{Organization: "Publisher Test", Country: "US", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	sc, err := ca.GenerateSigningCertificate(&cert.SigningCertConfig{CommonName: "pub-test", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	signer, err := signature.NewSigner(&signature.SignerConfig{CertificatePEM: sc.CertificatePEM, PrivateKeyPEM: sc.PrivateKeyPEM})
	require.NoError(t, err)
	verifier, err := signature.NewVerifier(&signature.VerifierConfig{CertificatePEM: sc.CertificatePEM})
	require.NoError(t, err)
	return signer, verifier
}

// TestPublishCommandWithSignerAndCallback_CompletionDuringSend delivers the
// completion event synchronously from inside SendCommand: the pending entry must
// already be registered, so the callback still fires.
func TestPublishCommandWithSignerAndCallback_CompletionDuringSend(t *testing.T) {
	var pub *commands.Publisher
	pub = newSendHookPublisher(t, func(cmd *types.SignedCommand) error {
		return pub.HandleEventUpdate(context.Background(), &types.Event{
			Type: types.EventCommandCompleted, StewardID: cmd.Command.StewardID, CommandID: cmd.Command.ID,
		})
	})

	signer, _ := newTestSignerAndVerifier(t)
	completed := make(chan *types.Event, 1)
	id, err := pub.PublishCommandWithSignerAndCallback(context.Background(), "steward-1",
		types.CommandPushSigningCert, map[string]interface{}{"k": "v"}, signer, time.Minute,
		func(ev *types.Event) { completed <- ev }, func() { t.Error("timeout must not fire") })
	require.NoError(t, err)

	select {
	case ev := <-completed:
		assert.Equal(t, id, ev.CommandID)
	case <-time.After(5 * time.Second):
		t.Fatal("completion delivered during SendCommand was lost")
	}
	assert.Empty(t, pub.GetPendingCommands())
}

// TestPublishCommandWithSignerAndCallback_SignsWithSuppliedSigner proves the
// signature verifies against the supplied signer's certificate (the publisher has
// no default signer here) and the term is stamped.
func TestPublishCommandWithSignerAndCallback_SignsWithSuppliedSigner(t *testing.T) {
	signer, verifier := newTestSignerAndVerifier(t)
	_, otherVerifier := newTestSignerAndVerifier(t)

	got := make(chan *types.SignedCommand, 1)
	pub := newSendHookPublisher(t, func(cmd *types.SignedCommand) error { got <- cmd; return nil })

	_, err := pub.PublishCommandWithSignerAndCallback(context.Background(), "steward-1",
		types.CommandPushSigningCert, map[string]interface{}{"serial": "42"}, signer, time.Minute, nil, nil)
	require.NoError(t, err)

	sc := <-got
	require.NotNil(t, sc.Signature)
	assert.Equal(t, uint64(9), sc.Command.Term)
	bytes, err := types.CommandSigningBytesVersion(&sc.Command, types.InterfaceParamsToStringMap(sc.Command.Params), types.CommandPayloadVersion(&sc.Command))
	require.NoError(t, err)
	assert.NoError(t, verifier.Verify(bytes, sc.Signature))
	assert.Error(t, otherVerifier.Verify(bytes, sc.Signature), "a different key must not verify")
}

func TestPublishCommandWithSignerAndCallback_SendFailureCancelsEntry(t *testing.T) {
	pub := newSendHookPublisher(t, func(*types.SignedCommand) error { return assert.AnError })
	signer, _ := newTestSignerAndVerifier(t)

	timedOut := make(chan struct{}, 1)
	_, err := pub.PublishCommandWithSignerAndCallback(context.Background(), "steward-1",
		types.CommandPushSigningCert, nil, signer, 50*time.Millisecond,
		func(*types.Event) { t.Error("complete must not fire") }, func() { timedOut <- struct{}{} })
	require.Error(t, err)
	assert.Empty(t, pub.GetPendingCommands())

	select {
	case <-timedOut:
		t.Fatal("timeout callback fired for a command that was never sent")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestPublishCommandWithSignerAndCallback_TimesOutWithoutCompletion(t *testing.T) {
	pub := newSendHookPublisher(t, func(*types.SignedCommand) error { return nil })
	signer, _ := newTestSignerAndVerifier(t)

	timedOut := make(chan struct{}, 1)
	_, err := pub.PublishCommandWithSignerAndCallback(context.Background(), "steward-1",
		types.CommandPushSigningCert, nil, signer, 50*time.Millisecond,
		func(*types.Event) { t.Error("complete must not fire") }, func() { timedOut <- struct{}{} })
	require.NoError(t, err)

	select {
	case <-timedOut:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout callback did not fire")
	}
	assert.Empty(t, pub.GetPendingCommands())
}

// callbackRecorder counts the callbacks of one callback publish.
type callbackRecorder struct {
	completions, timeouts atomic.Int32
	completed             chan *types.Event
	timedOut              chan struct{}
}

func newCallbackRecorder() *callbackRecorder {
	return &callbackRecorder{completed: make(chan *types.Event, 4), timedOut: make(chan struct{}, 4)}
}

func (r *callbackRecorder) onComplete(ev *types.Event) {
	r.completions.Add(1)
	r.completed <- ev
}

func (r *callbackRecorder) onTimeout() {
	r.timeouts.Add(1)
	r.timedOut <- struct{}{}
}

func (r *callbackRecorder) requireSilent(t *testing.T, wait time.Duration) {
	t.Helper()
	select {
	case <-r.completed:
		t.Fatal("OnComplete ran")
	case <-r.timedOut:
		t.Fatal("OnTimeout ran")
	case <-time.After(wait):
	}
}

func deliverEvents(pub *commands.Publisher, cmd *types.SignedCommand, evTypes ...types.EventType) error {
	for _, evType := range evTypes {
		if err := pub.HandleEventUpdate(context.Background(), stewardEvent(evType, cmd.Command.ID)); err != nil {
			return err
		}
	}
	return nil
}

func TestPublishCommandWithCallback_CompletionDuringSend(t *testing.T) {
	rec := newCallbackRecorder()
	var pub *commands.Publisher
	var sentID string
	pub = newSendHookPublisher(t, func(cmd *types.SignedCommand) error {
		sentID = cmd.Command.ID
		return deliverEvents(pub, cmd, types.EventCommandReceived, types.EventCommandCompleted)
	})

	id, err := pub.PublishCommandWithCallback(context.Background(), "steward-1",
		types.CommandSyncConfig, map[string]interface{}{"k": "v"}, time.Minute, rec.onComplete, rec.onTimeout)
	require.NoError(t, err)
	require.NotEmpty(t, id)
	assert.Equal(t, id, sentID, "the returned ID is the one the steward received")

	select {
	case ev := <-rec.completed:
		assert.Equal(t, id, ev.CommandID)
		assert.Equal(t, types.EventCommandCompleted, ev.Type)
	case <-time.After(5 * time.Second):
		t.Fatal("completion delivered during SendCommand was lost")
	}
	assert.Empty(t, pub.GetPendingCommands())

	require.NoError(t, pub.HandleEventUpdate(context.Background(), stewardEvent(types.EventCommandCompleted, id)))
	rec.requireSilent(t, 100*time.Millisecond)
	assert.Equal(t, int32(1), rec.completions.Load(), "OnComplete runs exactly once")
	assert.Zero(t, rec.timeouts.Load())
}

func TestPublishCommandWithCallback_SendFailureCancelsEntry(t *testing.T) {
	sends := 0
	pub := newSendHookPublisher(t, func(*types.SignedCommand) error {
		sends++
		return assert.AnError
	})

	rec := newCallbackRecorder()
	id, err := pub.PublishCommandWithCallback(context.Background(), "steward-1",
		types.CommandSyncConfig, nil, 50*time.Millisecond, rec.onComplete, rec.onTimeout)
	require.Error(t, err)
	assert.ErrorIs(t, err, assert.AnError, "the send error reaches the caller unchanged")
	assert.Empty(t, id)
	assert.Equal(t, 1, sends)
	assert.Empty(t, pub.GetPendingCommands())

	rec.requireSilent(t, 200*time.Millisecond)
}

// TestCallbackPublish_OutcomeDuringFailedSendRunsNoCallback settles the command
// while SendCommand is still running and then fails the send: the caller gets the
// error and nothing else.
func TestCallbackPublish_OutcomeDuringFailedSendRunsNoCallback(t *testing.T) {
	const timeout = 40 * time.Millisecond
	duringSend := map[string]func(pub *commands.Publisher, cmd *types.SignedCommand) error{
		"completed": func(pub *commands.Publisher, cmd *types.SignedCommand) error {
			return deliverEvents(pub, cmd, types.EventCommandReceived, types.EventCommandCompleted)
		},
		"failed": func(pub *commands.Publisher, cmd *types.SignedCommand) error {
			return deliverEvents(pub, cmd, types.EventCommandFailed)
		},
		"timeout": func(*commands.Publisher, *types.SignedCommand) error {
			time.Sleep(4 * timeout)
			return nil
		},
	}

	for entryPoint, publish := range callbackPublishVariants(t) {
		for outcome, settle := range duringSend {
			t.Run(entryPoint+"/"+outcome, func(t *testing.T) {
				rec := newCallbackRecorder()
				var pub *commands.Publisher
				pub = newSendHookPublisher(t, func(cmd *types.SignedCommand) error {
					require.NoError(t, settle(pub, cmd))
					return assert.AnError
				})

				id, err := publish(pub, timeout, rec.onComplete, rec.onTimeout)
				require.ErrorIs(t, err, assert.AnError)
				assert.Empty(t, id)
				assert.Empty(t, pub.GetPendingCommands())
				rec.requireSilent(t, 4*timeout)
			})
		}
	}
}

// TestCallbackPublish_OutcomeDuringSendIsDeliveredAfterTheSend holds the outcome
// while SendCommand is still running: no callback may run until the send has
// succeeded, and then exactly one does.
func TestCallbackPublish_OutcomeDuringSendIsDeliveredAfterTheSend(t *testing.T) {
	const timeout = 40 * time.Millisecond

	for entryPoint, publish := range callbackPublishVariants(t) {
		t.Run(entryPoint+"/failed event", func(t *testing.T) {
			rec := newCallbackRecorder()
			var pub *commands.Publisher
			pub = newSendHookPublisher(t, func(cmd *types.SignedCommand) error {
				require.NoError(t, deliverEvents(pub, cmd, types.EventCommandFailed, types.EventCommandCompleted))
				time.Sleep(4 * timeout)
				assert.Zero(t, rec.completions.Load()+rec.timeouts.Load(), "a callback ran before the send returned")
				return nil
			})

			id, err := publish(pub, timeout, rec.onComplete, rec.onTimeout)
			require.NoError(t, err)

			select {
			case ev := <-rec.completed:
				assert.Equal(t, id, ev.CommandID)
				assert.Equal(t, types.EventCommandFailed, ev.Type, "the first terminal event is the outcome")
			case <-time.After(5 * time.Second):
				t.Fatal("the held terminal event was never delivered")
			}
			rec.requireSilent(t, 4*timeout)
			assert.Empty(t, pub.GetPendingCommands())
		})

		t.Run(entryPoint+"/timeout", func(t *testing.T) {
			rec := newCallbackRecorder()
			pub := newSendHookPublisher(t, func(*types.SignedCommand) error {
				time.Sleep(4 * timeout)
				assert.Zero(t, rec.completions.Load()+rec.timeouts.Load(), "a callback ran before the send returned")
				return nil
			})

			id, err := publish(pub, timeout, rec.onComplete, rec.onTimeout)
			require.NoError(t, err)

			select {
			case <-rec.timedOut:
			case <-time.After(5 * time.Second):
				t.Fatal("the timeout that elapsed during the send was never delivered")
			}
			assert.Empty(t, pub.GetPendingCommands())

			require.NoError(t, pub.HandleEventUpdate(context.Background(), stewardEvent(types.EventCommandCompleted, id)))
			rec.requireSilent(t, 4*timeout)
			assert.Equal(t, int32(1), rec.timeouts.Load(), "OnTimeout runs exactly once")
		})
	}
}

// TestCallbackPublish_PanicInSendLeavesNoEntry: a send that panics must not
// leave an entry that stays pending with no way to settle.
func TestCallbackPublish_PanicInSendLeavesNoEntry(t *testing.T) {
	const timeout = 40 * time.Millisecond

	for entryPoint, publish := range callbackPublishVariants(t) {
		t.Run(entryPoint, func(t *testing.T) {
			rec := newCallbackRecorder()
			var pub *commands.Publisher
			pub = newSendHookPublisher(t, func(cmd *types.SignedCommand) error {
				require.NoError(t, deliverEvents(pub, cmd, types.EventCommandCompleted))
				panic("send blew up")
			})

			assert.PanicsWithValue(t, "send blew up", func() {
				_, _ = publish(pub, timeout, rec.onComplete, rec.onTimeout)
			})
			assert.Empty(t, pub.GetPendingCommands())
			rec.requireSilent(t, 4*timeout)
		})
	}
}

// TestCallbackPublish_HeldOutcomeRunsOffThePublishingGoroutine publishes while
// holding a lock the callback takes, as a caller may: the publish must return,
// and the callback must still run.
func TestCallbackPublish_HeldOutcomeRunsOffThePublishingGoroutine(t *testing.T) {
	for entryPoint, publish := range callbackPublishVariants(t) {
		t.Run(entryPoint, func(t *testing.T) {
			var pub *commands.Publisher
			pub = newSendHookPublisher(t, func(cmd *types.SignedCommand) error {
				return deliverEvents(pub, cmd, types.EventCommandCompleted)
			})

			var callerLock sync.Mutex
			completed := make(chan struct{})
			returned := make(chan error, 1)
			go func() {
				callerLock.Lock()
				defer callerLock.Unlock()
				_, err := publish(pub, time.Minute,
					func(*types.Event) {
						callerLock.Lock()
						defer callerLock.Unlock()
						close(completed)
					},
					func() { t.Error("timeout must not fire") })
				returned <- err
			}()

			select {
			case err := <-returned:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("publish did not return: the callback ran on the publishing goroutine")
			}
			select {
			case <-completed:
			case <-time.After(5 * time.Second):
				t.Fatal("the held completion was never delivered")
			}
		})
	}
}

// TestPublishCommandWithID_SendsCallerID verifies the caller's ID reaches the
// steward unchanged, with the term stamped, and that an empty ID sends nothing.
func TestPublishCommandWithID_SendsCallerID(t *testing.T) {
	const wantTerm uint64 = 7

	setup := func(t *testing.T) (*commands.Publisher, chan *types.SignedCommand) {
		pub, client := newTestPublisher(t, &staticTermSource{term: wantTerm})
		received := make(chan *types.SignedCommand, 2)
		require.NoError(t, client.SubscribeCommands(context.Background(), "steward-test", cpinterfaces.CommandHandler(func(_ context.Context, cmd *types.SignedCommand) error {
			received <- cmd
			return nil
		})))
		return pub, received
	}

	t.Run("sends caller ID and term", func(t *testing.T) {
		pub, received := setup(t)
		require.NoError(t, pub.PublishCommandWithID(context.Background(), "rec-1", "steward-test", types.CommandSyncConfig, nil))
		select {
		case cmd := <-received:
			assert.Equal(t, "rec-1", cmd.Command.ID)
			assert.Equal(t, wantTerm, cmd.Command.Term)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for command")
		}
	})

	t.Run("empty ID is rejected and nothing is sent", func(t *testing.T) {
		pub, received := setup(t)
		require.Error(t, pub.PublishCommandWithID(context.Background(), "", "steward-test", types.CommandSyncConfig, nil))
		require.Error(t, pub.TriggerConfigSyncWithID(context.Background(), "", "steward-test"))
		select {
		case <-received:
			t.Fatal("no command may be sent for an empty ID")
		case <-time.After(200 * time.Millisecond):
		}
	})

	t.Run("TriggerConfigSyncWithID sends sync_config under the ID", func(t *testing.T) {
		pub, received := setup(t)
		require.NoError(t, pub.TriggerConfigSyncWithID(context.Background(), "rec-2", "steward-test"))
		select {
		case cmd := <-received:
			assert.Equal(t, "rec-2", cmd.Command.ID)
			assert.Equal(t, types.CommandSyncConfig, cmd.Command.Type)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for command")
		}
	})
}

// raisableTermSource is a settable TermSource.
type raisableTermSource struct{ term atomic.Uint64 }

func (r *raisableTermSource) GetTerm() uint64 { return r.term.Load() }

func TestPublisher_RetryFenced_FreshTermAndBudget(t *testing.T) {
	ctx := context.Background()
	terms := &raisableTermSource{}
	terms.term.Store(3)

	bus := memory.NewBus()
	server := memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	client := memory.New(memory.ModeClient)
	require.NoError(t, client.Initialize(ctx, map[string]interface{}{"bus": bus, "steward_id": "steward-test"}))
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = client.Stop(stopCtx)
		_ = server.Stop(stopCtx)
	})

	pub, err := commands.New(&commands.Config{
		ControlPlane:    server,
		TermSource:      terms,
		FenceRetryDelay: 10 * time.Millisecond,
		Logger:          logging.NewLogger("error"),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = pub.Stop(ctx) })

	received := make(chan *types.SignedCommand, 8)
	require.NoError(t, client.SubscribeCommands(ctx, "steward-test", cpinterfaces.CommandHandler(func(_ context.Context, cmd *types.SignedCommand) error {
		received <- cmd
		return nil
	})))

	type sent struct {
		attempt int
		err     error
	}
	sentCh := make(chan sent, 8)
	onSent := func(attempt int, err error) { sentCh <- sent{attempt, err} }

	// The term is raised before the retry fires; the re-send must carry it.
	terms.term.Store(6)
	require.True(t, pub.RetryFenced("cmd-1", "cmd-1", "steward-test", types.CommandSyncConfig, nil, onSent))
	select {
	case cmd := <-received:
		assert.Equal(t, "cmd-1", cmd.Command.ID)
		assert.Equal(t, uint64(6), cmd.Command.Term)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the retry")
	}
	select {
	case s := <-sentCh:
		assert.Equal(t, 1, s.attempt)
		assert.NoError(t, s.err)
	case <-time.After(5 * time.Second):
		t.Fatal("onSent not called")
	}

	// Budget: attempts 2 and 3 are accepted, the 4th call is refused.
	terms.term.Store(7)
	// They are counted for the row, whatever command ID is sent.
	require.True(t, pub.RetryFenced("cmd-1", "cmd-1~0a0a0a0a", "steward-test", types.CommandSyncConfig, nil, onSent))
	require.True(t, pub.RetryFenced("cmd-1", "cmd-1~0b0b0b0b", "steward-test", types.CommandSyncConfig, nil, onSent))
	for i := 0; i < 2; i++ {
		select {
		case cmd := <-received:
			assert.Equal(t, uint64(7), cmd.Command.Term)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for retry")
		}
	}
	assert.False(t, pub.RetryFenced("cmd-1", "cmd-1~0c0c0c0c", "steward-test", types.CommandSyncConfig, nil, onSent))
	time.Sleep(100 * time.Millisecond)
	assert.Empty(t, received, "an over-budget call must schedule no send")

	// The count was cleared on exhaustion, and other IDs have their own budget.
	assert.True(t, pub.RetryFenced("cmd-2", "cmd-2", "steward-test", types.CommandSyncConfig, nil, nil))
}

func TestPublisher_Stop_CancelsPendingFenceRetries(t *testing.T) {
	ctx := context.Background()
	pub, client := newTestPublisher(t, &staticTermSource{term: 1})
	_ = client
	received := make(chan *types.SignedCommand, 1)
	require.NoError(t, client.SubscribeCommands(ctx, "steward-test", cpinterfaces.CommandHandler(func(_ context.Context, cmd *types.SignedCommand) error {
		received <- cmd
		return nil
	})))

	// Default 2s delay: Stop lands well before the timer fires.
	require.True(t, pub.RetryFenced("cmd-stop", "cmd-stop", "steward-test", types.CommandSyncConfig, nil, nil))
	require.NoError(t, pub.Stop(ctx))
	assert.False(t, pub.RetryFenced("cmd-after", "cmd-after", "steward-test", types.CommandSyncConfig, nil, nil))

	select {
	case <-received:
		t.Fatal("a retry fired after Stop")
	case <-time.After(2500 * time.Millisecond):
	}
}

// TestPublisher_SignsEveryCommandOverV2 proves the publisher signs every command,
// for a steward it has never heard from, over the term-covering payload (#5285): the
// signature verifies over it, fails once the term is altered, and a fresh steward
// handler accepts the command.
func TestPublisher_SignsEveryCommandOverV2(t *testing.T) {
	signer, verifier := newTestSignerAndVerifier(t)

	sent := make(chan *types.SignedCommand, 2)
	pub, err := commands.New(&commands.Config{
		ControlPlane: &sendHookCP{onSend: func(sc *types.SignedCommand) error { sent <- sc; return nil }},
		Signer:       signer,
		TermSource:   &staticTermSource{term: 9},
		Logger:       logging.NewLogger("error"),
	})
	require.NoError(t, err)

	_, err = pub.PublishCommand(context.Background(), "steward-1", types.CommandSyncConfig, map[string]interface{}{"k": "v"})
	require.NoError(t, err)
	cmd := <-sent

	raw := types.InterfaceParamsToStringMap(cmd.Command.Params)
	assert.Equal(t, types.SigningPayloadV2, cmd.Command.SigningPayloadVersion)
	v2Bytes, err := types.CommandSigningBytesVersion(&cmd.Command, raw, types.SigningPayloadV2)
	require.NoError(t, err)
	assert.NoError(t, verifier.Verify(v2Bytes, cmd.Signature))
	tampered := cmd.Command
	tampered.Term = 1 << 60
	tamperedBytes, err := types.CommandSigningBytesVersion(&tampered, raw, types.SigningPayloadV2)
	require.NoError(t, err)
	assert.Error(t, verifier.Verify(tamperedBytes, cmd.Signature), "altering the term must break the v2 signature")

	ctx := context.Background()
	steward, err := stewardcommands.New(&stewardcommands.Config{
		StewardID: "steward-1",
		OnStatus:  func(context.Context, *types.Event) {},
		Logger:    logging.NewLogger("error"),
		Verifier:  verifier,
	})
	require.NoError(t, err)
	steward.RegisterHandler(types.CommandSyncConfig, func(context.Context, *types.Command) error { return nil })
	require.NoError(t, steward.HandleCommand(ctx, cmd), "a fresh steward must accept the stamped v2 command")
	steward.Wait()
}

type callbackPublish func(pub *commands.Publisher, timeout time.Duration, onComplete func(*types.Event), onTimeout func()) (string, error)

// callbackPublishVariants returns both callback publish entry points: they share
// the pending table, so the completion contract must hold for each.
func callbackPublishVariants(t *testing.T) map[string]callbackPublish {
	t.Helper()
	signer, _ := newTestSignerAndVerifier(t)
	return map[string]callbackPublish{
		"PublishCommandWithCallback": func(pub *commands.Publisher, timeout time.Duration, onComplete func(*types.Event), onTimeout func()) (string, error) {
			return pub.PublishCommandWithCallback(context.Background(), "steward-1",
				types.CommandSyncConfig, nil, timeout, onComplete, onTimeout)
		},
		"PublishCommandWithSignerAndCallback": func(pub *commands.Publisher, timeout time.Duration, onComplete func(*types.Event), onTimeout func()) (string, error) {
			return pub.PublishCommandWithSignerAndCallback(context.Background(), "steward-1",
				types.CommandPushSigningCert, nil, signer, timeout, onComplete, onTimeout)
		},
	}
}

func stewardEvent(eventType types.EventType, commandID string) *types.Event {
	return eventFrom("steward-1", eventType, commandID)
}

func eventFrom(stewardID string, eventType types.EventType, commandID string) *types.Event {
	return &types.Event{Type: eventType, StewardID: stewardID, CommandID: commandID, Timestamp: time.Now()}
}

// TestHandleEventUpdate_ReceivedThenTerminal_CompletesOnceWithTerminalEvent
// drives the event order every steward produces: command_received, then the
// terminal event. The acknowledgement must not be delivered as a completion,
// and the terminal event must be delivered exactly once.
func TestHandleEventUpdate_ReceivedThenTerminal_CompletesOnceWithTerminalEvent(t *testing.T) {
	for name, publish := range callbackPublishVariants(t) {
		for _, terminal := range []types.EventType{types.EventCommandCompleted, types.EventCommandFailed} {
			t.Run(name+"/"+string(terminal), func(t *testing.T) {
				pub := newSendHookPublisher(t, func(*types.SignedCommand) error { return nil })
				ctx := context.Background()

				delivered := make(chan *types.Event, 4)
				id, err := publish(pub, time.Minute,
					func(ev *types.Event) { delivered <- ev },
					func() { t.Error("timeout must not fire") })
				require.NoError(t, err)

				require.NoError(t, pub.HandleEventUpdate(ctx, stewardEvent(types.EventCommandReceived, id)))
				assert.Empty(t, delivered, "command_received must not be delivered as a completion")
				assert.Equal(t, []string{id}, pub.GetPendingCommands(), "command_received must leave the command pending")

				terminalEvent := stewardEvent(terminal, id)
				require.NoError(t, pub.HandleEventUpdate(ctx, terminalEvent))
				require.Len(t, delivered, 1)
				assert.Same(t, terminalEvent, <-delivered)
				assert.Empty(t, pub.GetPendingCommands())

				// A repeated terminal event, or a late acknowledgement, finds no
				// pending entry and is not delivered a second time.
				require.NoError(t, pub.HandleEventUpdate(ctx, stewardEvent(terminal, id)))
				require.NoError(t, pub.HandleEventUpdate(ctx, stewardEvent(types.EventCommandReceived, id)))
				assert.Empty(t, delivered, "OnComplete must run at most once per command")
			})
		}
	}
}

// TestHandleEventUpdate_ReceivedOnly_TimesOut covers a steward that acknowledges
// a command and never finishes it: the timeout stays armed, OnTimeout fires,
// the entry is removed and OnComplete never runs, not even for a completion
// that arrives after the timeout.
func TestHandleEventUpdate_ReceivedOnly_TimesOut(t *testing.T) {
	const timeout = 150 * time.Millisecond

	for name, publish := range callbackPublishVariants(t) {
		t.Run(name, func(t *testing.T) {
			pub := newSendHookPublisher(t, func(*types.SignedCommand) error { return nil })
			ctx := context.Background()

			var completions atomic.Int32
			timedOut := make(chan time.Time, 1)
			start := time.Now()
			id, err := publish(pub, timeout,
				func(*types.Event) { completions.Add(1) },
				func() { timedOut <- time.Now() })
			require.NoError(t, err)

			require.NoError(t, pub.HandleEventUpdate(ctx, stewardEvent(types.EventCommandReceived, id)))
			assert.Equal(t, []string{id}, pub.GetPendingCommands())

			select {
			case firedAt := <-timedOut:
				assert.GreaterOrEqual(t, firedAt.Sub(start), timeout, "OnTimeout fired before the timeout elapsed")
			case <-time.After(5 * time.Second):
				t.Fatal("OnTimeout did not fire after command_received")
			}
			assert.Empty(t, pub.GetPendingCommands(), "the timed-out entry must be removed")

			require.NoError(t, pub.HandleEventUpdate(ctx, stewardEvent(types.EventCommandCompleted, id)))
			assert.Zero(t, completions.Load(), "OnComplete must never run once OnTimeout fired")
		})
	}
}

// TestHandleEventUpdate_TerminalFromOtherSteward_DoesNotSettle sends a terminal
// event for a pending command from a steward the command was not sent to: the
// command stays pending with no callback, a warning is logged, and the target's
// own terminal event still settles it once.
func TestHandleEventUpdate_TerminalFromOtherSteward_DoesNotSettle(t *testing.T) {
	for name, publish := range callbackPublishVariants(t) {
		for _, terminal := range []types.EventType{types.EventCommandCompleted, types.EventCommandFailed} {
			t.Run(name+"/"+string(terminal), func(t *testing.T) {
				logger := logging.NewCapturingLogger()
				pub := newSendHookPublisherWithLogger(t, func(*types.SignedCommand) error { return nil }, logger)
				ctx := context.Background()

				rec := newCallbackRecorder()
				id, err := publish(pub, time.Minute, rec.onComplete, rec.onTimeout)
				require.NoError(t, err)

				require.NoError(t, pub.HandleEventUpdate(ctx, eventFrom("steward-2", terminal, id)))
				assert.Equal(t, []string{id}, pub.GetPendingCommands(), "a foreign terminal event must leave the command pending")
				rec.requireSilent(t, 100*time.Millisecond)

				entry, ok := logger.FindWarn("command event steward does not match command target")
				require.True(t, ok, "the refused event must be logged as a warning")
				assert.Equal(t, id, entry["command_id"])
				assert.Equal(t, "steward-1", entry["target_steward_id"])
				assert.Equal(t, "steward-2", entry["event_steward_id"])

				own := stewardEvent(terminal, id)
				require.NoError(t, pub.HandleEventUpdate(ctx, own))
				select {
				case ev := <-rec.completed:
					assert.Same(t, own, ev)
				case <-time.After(5 * time.Second):
					t.Fatal("the target's terminal event did not settle the command")
				}
				assert.Empty(t, pub.GetPendingCommands())
				rec.requireSilent(t, 100*time.Millisecond)
				assert.Equal(t, int32(1), rec.completions.Load())
				assert.Zero(t, rec.timeouts.Load())
			})
		}
	}
}

// TestHandleEventUpdate_TerminalFromOtherSteward_TimeoutStillFires proves a
// refused terminal event, from another steward or with no steward ID, does not
// disarm the timeout.
func TestHandleEventUpdate_TerminalFromOtherSteward_TimeoutStillFires(t *testing.T) {
	const timeout = 150 * time.Millisecond

	for name, publish := range callbackPublishVariants(t) {
		for caseName, stewardID := range map[string]string{"mismatched": "steward-2", "empty": ""} {
			t.Run(name+"/"+caseName, func(t *testing.T) {
				pub := newSendHookPublisher(t, func(*types.SignedCommand) error { return nil })
				rec := newCallbackRecorder()
				id, err := publish(pub, timeout, rec.onComplete, rec.onTimeout)
				require.NoError(t, err)

				require.NoError(t, pub.HandleEventUpdate(context.Background(),
					eventFrom(stewardID, types.EventCommandCompleted, id)))

				select {
				case <-rec.timedOut:
				case <-rec.completed:
					t.Fatal("OnComplete ran for a refused event")
				case <-time.After(5 * time.Second):
					t.Fatal("OnTimeout did not fire after a refused terminal event")
				}
				assert.Empty(t, pub.GetPendingCommands())
				rec.requireSilent(t, 3*timeout)
				assert.Equal(t, int32(1), rec.timeouts.Load(), "OnTimeout runs exactly once")
				assert.Zero(t, rec.completions.Load())
			})
		}
	}
}

// TestHandleEventUpdate_TerminalFromOtherSteward_DuringSendIsNotHeld delivers a
// foreign terminal event while the send is in flight: it must not be held for
// delivery once the send returns.
func TestHandleEventUpdate_TerminalFromOtherSteward_DuringSendIsNotHeld(t *testing.T) {
	for name, publish := range callbackPublishVariants(t) {
		t.Run(name, func(t *testing.T) {
			rec := newCallbackRecorder()
			var pub *commands.Publisher
			pub = newSendHookPublisher(t, func(cmd *types.SignedCommand) error {
				return pub.HandleEventUpdate(context.Background(),
					eventFrom("steward-2", types.EventCommandCompleted, cmd.Command.ID))
			})

			id, err := publish(pub, time.Minute, rec.onComplete, rec.onTimeout)
			require.NoError(t, err)
			assert.Equal(t, []string{id}, pub.GetPendingCommands())
			rec.requireSilent(t, 100*time.Millisecond)

			own := stewardEvent(types.EventCommandCompleted, id)
			require.NoError(t, pub.HandleEventUpdate(context.Background(), own))
			select {
			case ev := <-rec.completed:
				assert.Same(t, own, ev)
			case <-time.After(5 * time.Second):
				t.Fatal("the target's terminal event did not settle the command")
			}
			assert.Empty(t, pub.GetPendingCommands())
			rec.requireSilent(t, 100*time.Millisecond)
			assert.Equal(t, int32(1), rec.completions.Load())
		})
	}
}

// TestHandleEventUpdate_EmptyStewardIDNeverSettles pins the fail-closed rule: an
// event with no steward ID settles nothing, even a command whose recorded
// target is empty too.
func TestHandleEventUpdate_EmptyStewardIDNeverSettles(t *testing.T) {
	logger := logging.NewCapturingLogger()
	pub := newSendHookPublisherWithLogger(t, func(*types.SignedCommand) error { return nil }, logger)
	ctx := context.Background()

	rec := newCallbackRecorder()
	id, err := pub.PublishCommandWithCallback(ctx, "", types.CommandSyncConfig, nil, time.Minute, rec.onComplete, rec.onTimeout)
	require.NoError(t, err)

	require.NoError(t, pub.HandleEventUpdate(ctx, eventFrom("", types.EventCommandCompleted, id)))
	assert.Equal(t, []string{id}, pub.GetPendingCommands())
	rec.requireSilent(t, 100*time.Millisecond)
	_, warned := logger.FindWarn("command event steward does not match command target")
	assert.True(t, warned)
}

// TestHandleEventUpdate_RefusedEventLogValuesAreSanitized feeds control
// characters through both steward IDs of the refusal warning.
func TestHandleEventUpdate_RefusedEventLogValuesAreSanitized(t *testing.T) {
	const target = "steward-1\nforged=target"
	const other = "steward-2\r\nforged=event"

	logger := logging.NewCapturingLogger()
	pub := newSendHookPublisherWithLogger(t, func(*types.SignedCommand) error { return nil }, logger)
	ctx := context.Background()

	id, err := pub.PublishCommandWithCallback(ctx, target, types.CommandSyncConfig, nil, time.Minute, nil, nil)
	require.NoError(t, err)
	require.NoError(t, pub.HandleEventUpdate(ctx, eventFrom(other, types.EventCommandCompleted, id)))

	entry, ok := logger.FindWarn("command event steward does not match command target")
	require.True(t, ok)
	assert.Equal(t, id, entry["command_id"])
	assert.Equal(t, logging.SanitizeLogValue(target), entry["target_steward_id"])
	assert.Equal(t, logging.SanitizeLogValue(other), entry["event_steward_id"])
	for _, key := range []string{"target_steward_id", "event_steward_id"} {
		assert.NotContains(t, entry[key], "\n")
		assert.NotContains(t, entry[key], "\r")
	}
}
