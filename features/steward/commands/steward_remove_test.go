// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package commands

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

// recordingRemover implements Remover and records its calls. The package has no
// real implementation to use.
type recordingRemover struct {
	mu       sync.Mutex
	started  []string
	released int
	log      []string
	err      error

	// onStart runs during Start; discardErr is what discarding returns.
	onStart    func()
	discardErr error
	discarded  int

	// untilDone makes Start wait for the end of its context.
	untilDone bool

	// entered receives once per Start, and Start then waits for proceed, when both
	// are set.
	entered chan struct{}
	proceed chan struct{}
}

func (r *recordingRemover) Start(ctx context.Context, executionID string) (func(), func() error, error) {
	r.mu.Lock()
	r.started = append(r.started, executionID)
	err := r.err
	r.mu.Unlock()
	if r.entered != nil {
		r.entered <- struct{}{}
		<-r.proceed
	}
	if r.untilDone {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	if r.onStart != nil {
		r.onStart()
	}
	if err != nil {
		return nil, nil, err
	}
	release := func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.released++
		r.log = append(r.log, "release")
	}
	discard := func() error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.discarded++
		r.log = append(r.log, "discard")
		return r.discardErr
	}
	return release, discard, nil
}

func (r *recordingRemover) note(entry string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.log = append(r.log, entry)
}

func (r *recordingRemover) state() (started []string, released int, log []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.started), r.released, slices.Clone(r.log)
}

type removeFixture struct {
	h       *Handler
	remover *recordingRemover
	op      *actionFixture // signs operator envelopes
	signer  *signature.ConfigSigner
	events  func() []*cpTypes.Event
}

type removeOpts struct {
	noRemover  bool
	noVerifier bool
	// onCompletion runs when the handler sends a script_completed event.
	onCompletion func(context.Context)
}

// newRemoveFixture builds a handler that verifies the controller's command
// signature and operator envelopes, with a recording Remover.
func newRemoveFixture(t *testing.T, o removeOpts) *removeFixture {
	t.Helper()
	ca, caPool := sigTestCA(t)
	operator := sigTestOperatorCert(t, ca, boundPayloadSigning)
	controller := sigTestManifestSigningCert(t, ca)
	signer, err := signature.NewSigner(&signature.SignerConfig{CertificatePEM: controller.CertificatePEM, PrivateKeyPEM: controller.PrivateKeyPEM})
	require.NoError(t, err)
	verifier, err := signature.NewVerifier(&signature.VerifierConfig{CertificatePEM: controller.CertificatePEM})
	require.NoError(t, err)

	remover := &recordingRemover{}
	record, events := collectEvents()
	cfg := &Config{
		StewardID: "steward-test",
		OnStatus: func(ctx context.Context, e *cpTypes.Event) {
			record(ctx, e)
			if e.Type == cpTypes.EventScriptCompleted {
				remover.note("report")
				if o.onCompletion != nil {
					o.onCompletion(ctx)
				}
			}
		},
		Logger:             newTestLogger(t),
		ControllerCARoots:  caPool,
		RevocationVerifier: newRosterVerifier(t, ca, caPool, rootScopeSignerEntry(operator)),
	}
	if !o.noVerifier {
		cfg.Verifier = verifier
	}
	h, err := New(cfg)
	require.NoError(t, err)
	h.registerStewardAction(&recordingServiceController{self: map[string]bool{}}, newPlatformProcessController())
	if !o.noRemover {
		h.SetRemover(remover)
	}
	return &removeFixture{h: h, remover: remover, op: &actionFixture{signer: operator}, signer: signer, events: events}
}

// removeParams are the params of a steward.remove command without an operator proof.
func removeParams(stewardID string) map[string]interface{} {
	return map[string]interface{}{
		"execution_id": "exec-remove",
		"verb":         "steward.remove",
		"target":       map[string]interface{}{"kind": "steward", "name": stewardID},
		"parameters":   map[string]string{},
	}
}

func removeCommand(params map[string]interface{}) *cpTypes.SignedCommand {
	return &cpTypes.SignedCommand{Command: cpTypes.Command{
		ID: fmt.Sprintf("cmd-remove-%d", time.Now().UnixNano()), Type: cpTypes.CommandStewardAction,
		StewardID: "steward-test", Timestamp: time.Now(), Params: params,
	}}
}

// prove adds to params an operator envelope over the action verb on stewardID,
// for the devices targets.
func (f *removeFixture) prove(t *testing.T, params map[string]interface{}, verb, stewardID string, targets ...string) map[string]interface{} {
	t.Helper()
	content := testActionContent(t, operatorpayload.Action{Verb: verb, TargetKind: "steward", TargetName: stewardID, Parameters: map[string]string{}})
	for k, v := range signedActionParams(t, f.op.signer, content, targets, sigTestNonce(t), time.Now().Add(time.Minute)) {
		params[k] = v
	}
	return params
}

// sign signs sc as the controller does.
func (f *removeFixture) sign(t *testing.T, sc *cpTypes.SignedCommand) *cpTypes.SignedCommand {
	t.Helper()
	sc.Command.SigningPayloadVersion = cpTypes.SigningPayloadV2
	raw := cpTypes.InterfaceParamsToStringMap(sc.Command.Params)
	data, err := cpTypes.CommandSigningBytesVersion(&sc.Command, raw, cpTypes.SigningPayloadV2)
	require.NoError(t, err)
	sc.Signature, err = f.signer.Sign(data)
	require.NoError(t, err)
	return sc
}

func (f *removeFixture) handle(sc *cpTypes.SignedCommand) error {
	err := f.h.HandleCommand(context.Background(), sc)
	f.h.Wait()
	return err
}

// send signs a command with params and handles it to the end.
func (f *removeFixture) send(t *testing.T, params map[string]interface{}) {
	t.Helper()
	require.NoError(t, f.handle(f.sign(t, removeCommand(params))))
}

func (f *removeFixture) requireStarted(t *testing.T) {
	t.Helper()
	started, released, log := f.remover.state()
	require.Equal(t, []string{"exec-remove"}, started)
	assert.Equal(t, 1, released)
	assert.Equal(t, []string{"report", "release"}, log, "the job goes on only after the start was reported")

	ev := firstEventOfType(f.events(), cpTypes.EventScriptCompleted)
	require.NotNil(t, ev)
	assert.Equal(t, map[string]interface{}{
		"execution_id": "exec-remove", "exit_code": 0, "result_code": "ok", "verb": "steward.remove",
	}, ev.Details)
}

// requireRefused asserts the command failed and the Remover was never called.
func requireRefused(t *testing.T, remover *recordingRemover, events []*cpTypes.Event) {
	t.Helper()
	started, _, _ := remover.state()
	assert.Empty(t, started, "Start must not be called")
	assert.Nil(t, firstEventOfType(events, cpTypes.EventScriptCompleted))
	assert.NotNil(t, firstEventOfType(events, cpTypes.EventCommandFailed))
}

func TestStewardRemove_UnlockedWithoutProofRuns(t *testing.T) {
	f := newRemoveFixture(t, removeOpts{})
	f.send(t, removeParams("steward-test"))
	f.requireStarted(t)
}

func TestStewardRemove_UnlockedWithValidProofRuns(t *testing.T) {
	f := newRemoveFixture(t, removeOpts{})
	f.send(t, f.prove(t, removeParams("steward-test"), "steward.remove", "steward-test", "steward-test"))
	f.requireStarted(t)
}

func TestStewardRemove_AnyOperatorProofParamIsVerified(t *testing.T) {
	keys := append(slices.Clone(operatorProofParamKeys[:]), "targets")
	for _, key := range keys {
		for _, value := range []string{"", "x"} {
			t.Run(key+"="+value, func(t *testing.T) {
				f := newRemoveFixture(t, removeOpts{})
				params := removeParams("steward-test")
				params[key] = value
				f.send(t, params)
				requireRefused(t, f.remover, f.events())
			})
		}
	}
}

func TestStewardRemove_BadProofRefused(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, *removeFixture, map[string]interface{}){
		"signature value missing": func(t *testing.T, f *removeFixture, p map[string]interface{}) {
			delete(p, "signature_value")
		},
		"signed for another device": func(t *testing.T, f *removeFixture, p map[string]interface{}) {
			f.prove(t, p, "steward.remove", "steward-test", "steward-other")
		},
		"signed for another verb": func(t *testing.T, f *removeFixture, p map[string]interface{}) {
			f.prove(t, p, "service.stop", "steward-test", "steward-test")
		},
		"expiry beyond the ceiling": func(t *testing.T, f *removeFixture, p map[string]interface{}) {
			p["expires_at"] = time.Now().Add(operatorpayload.ActionEnvelopeMaxTTL + time.Hour).UTC().Format(time.RFC3339)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRemoveFixture(t, removeOpts{})
			params := f.prove(t, removeParams("steward-test"), "steward.remove", "steward-test", "steward-test")
			mutate(t, f, params)
			f.send(t, params)
			requireRefused(t, f.remover, f.events())
		})
	}
}

func TestStewardRemove_InvalidRequestRefused(t *testing.T) {
	for name, mutate := range map[string]func(map[string]interface{}){
		"wrong target id": func(p map[string]interface{}) {
			p["target"] = map[string]interface{}{"kind": "steward", "name": "steward-other"}
		},
		"wrong target kind": func(p map[string]interface{}) {
			p["target"] = map[string]interface{}{"kind": "service", "name": "steward-test"}
		},
		"no target":             func(p map[string]interface{}) { delete(p, "target") },
		"parameters":            func(p map[string]interface{}) { p["parameters"] = map[string]string{"force": "true"} },
		"malformed parameters":  func(p map[string]interface{}) { p["parameters"] = "[1]" },
		"unknown extra param":   func(p map[string]interface{}) { p["extra"] = "x" },
		"script content":        func(p map[string]interface{}) { p["script_content"] = "x" },
		"no execution id":       func(p map[string]interface{}) { delete(p, "execution_id") },
		"execution id slash":    func(p map[string]interface{}) { p["execution_id"] = "a/b" },
		"execution id too long": func(p map[string]interface{}) { p["execution_id"] = strings.Repeat("a", 129) },
		"verb with space":       func(p map[string]interface{}) { p["verb"] = "steward.remove " },
		"verb in another case":  func(p map[string]interface{}) { p["verb"] = "Steward.Remove" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newRemoveFixture(t, removeOpts{})
			params := removeParams("steward-test")
			mutate(params)
			f.send(t, params)
			requireRefused(t, f.remover, f.events())
		})
	}
}

func TestStewardRemove_OtherVerbsStillNeedProof(t *testing.T) {
	for verb, spec := range stewardActionVerbs {
		if verb == verbStewardRemove {
			continue
		}
		t.Run(verb, func(t *testing.T) {
			f := newRemoveFixture(t, removeOpts{})
			params := removeParams("steward-test")
			params["verb"] = verb
			params["target"] = map[string]interface{}{"kind": spec.targetKind, "name": "1234"}
			f.send(t, params)
			requireRefused(t, f.remover, f.events())
		})
	}
}

// What HandleCommand checks before the handler runs holds for a removal without
// an operator proof.
func TestStewardRemove_CommandAuthentication(t *testing.T) {
	for name, tc := range map[string]struct {
		command func(*testing.T, *removeFixture) *cpTypes.SignedCommand
		want    error
	}{
		"unsigned": {func(*testing.T, *removeFixture) *cpTypes.SignedCommand {
			return removeCommand(removeParams("steward-test"))
		}, ErrUnauthenticatedCommand},
		"changed after signing": {func(t *testing.T, f *removeFixture) *cpTypes.SignedCommand {
			sc := f.sign(t, removeCommand(removeParams("steward-test")))
			sc.Command.Params["execution_id"] = "exec-other"
			return sc
		}, nil},
		"addressed to another steward": {func(t *testing.T, f *removeFixture) *cpTypes.SignedCommand {
			sc := removeCommand(removeParams("steward-test"))
			sc.Command.StewardID = "steward-other"
			return f.sign(t, sc)
		}, ErrWrongSteward},
		"old": {func(t *testing.T, f *removeFixture) *cpTypes.SignedCommand {
			sc := removeCommand(removeParams("steward-test"))
			sc.Command.Timestamp = time.Now().Add(-10 * time.Minute)
			return f.sign(t, sc)
		}, ErrCommandStale},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRemoveFixture(t, removeOpts{})
			err := f.handle(tc.command(t, f))
			require.Error(t, err)
			if tc.want != nil {
				assert.ErrorIs(t, err, tc.want)
			}
			started, _, _ := f.remover.state()
			assert.Empty(t, started)
		})
	}
}

func TestStewardRemove_ReplayRefused(t *testing.T) {
	f := newRemoveFixture(t, removeOpts{})
	sc := f.sign(t, removeCommand(removeParams("steward-test")))
	require.NoError(t, f.handle(sc))
	require.ErrorIs(t, f.handle(sc), ErrCommandDuplicate)
	f.requireStarted(t)
}

// A handler without a verifier accepts unsigned commands, so the removal needs
// an operator proof there.
func TestStewardRemove_NoVerifierNeedsProof(t *testing.T) {
	f := newRemoveFixture(t, removeOpts{noVerifier: true})
	require.NoError(t, f.handle(removeCommand(removeParams("steward-test"))))
	requireRefused(t, f.remover, f.events())

	require.NoError(t, f.handle(removeCommand(f.prove(t, removeParams("steward-test"), "steward.remove", "steward-test", "steward-test"))))
	started, _, _ := f.remover.state()
	assert.Equal(t, []string{"exec-remove"}, started)
}

func TestStewardRemove_DigitsOnlyExecutionIDFromTheWire(t *testing.T) {
	f := newRemoveFixture(t, removeOpts{})
	params := removeParams("steward-test")
	params["execution_id"] = "12345"
	sc := f.sign(t, removeCommand(params))
	sc.RawParams = cpTypes.InterfaceParamsToStringMap(sc.Command.Params)
	sc.Command.Params["execution_id"] = float64(12345) // as the transport decodes it
	require.NoError(t, f.handle(sc))
	started, _, _ := f.remover.state()
	assert.Equal(t, []string{"12345"}, started)
}

func TestStewardRemove_StartErrorReported(t *testing.T) {
	for name, tc := range map[string]struct {
		err          error
		code, reason string
	}{
		"failed":      {errors.New("no room\nfor the job\xff"), "failed", "no room for the job"},
		"unsupported": {fmt.Errorf("container: %w", ErrRemovalUnsupported), "unsupported", "container: remote removal is not supported"},
		"long":        {errors.New(strings.Repeat("a", 2000)), "failed", strings.Repeat("a", 1000)},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRemoveFixture(t, removeOpts{})
			f.remover.err = tc.err
			f.send(t, removeParams("steward-test"))

			ev := firstEventOfType(f.events(), cpTypes.EventScriptCompleted)
			require.NotNil(t, ev)
			assert.Equal(t, map[string]interface{}{
				"execution_id": "exec-remove", "exit_code": 1, "result_code": tc.code,
				"verb": "steward.remove", "reason": tc.reason,
			}, ev.Details)
			_, released, _ := f.remover.state()
			assert.Zero(t, released)
		})
	}
}

func TestStewardRemove_NoRemoverIsUnsupported(t *testing.T) {
	f := newRemoveFixture(t, removeOpts{noRemover: true})
	f.send(t, removeParams("steward-test"))
	ev := firstEventOfType(f.events(), cpTypes.EventScriptCompleted)
	require.NotNil(t, ev)
	assert.Equal(t, "unsupported", ev.Details["result_code"])
	assert.Equal(t, "steward.remove", ev.Details["verb"])
}

func TestStewardRemove_ReleasedWhenReportingFails(t *testing.T) {
	f := newRemoveFixture(t, removeOpts{onCompletion: func(context.Context) { panic("event channel broke") }})
	f.send(t, removeParams("steward-test"))
	_, released, _ := f.remover.state()
	assert.Equal(t, 1, released)
}

// A shutdown of the client ends the start, and the result still goes out on a
// context of its own.
func TestStewardRemove_ShutdownEndsTheStart(t *testing.T) {
	var reportErr error
	var bounded bool
	f := newRemoveFixture(t, removeOpts{onCompletion: func(ctx context.Context) {
		reportErr = ctx.Err()
		_, bounded = ctx.Deadline()
	}})
	f.remover.untilDone = true
	shutdown, stop := context.WithCancel(context.Background())
	defer stop()
	f.h.SetRemovalHost(RemovalHost{Lifetime: func(context.Context) (context.Context, context.CancelFunc) {
		return context.WithCancel(shutdown)
	}})

	require.NoError(t, f.h.HandleCommand(context.Background(), f.sign(t, removeCommand(removeParams("steward-test")))))
	require.Eventually(t, func() bool { started, _, _ := f.remover.state(); return len(started) == 1 },
		30*time.Second, 10*time.Millisecond)
	stop()
	f.h.Wait()

	ev := firstEventOfType(f.events(), cpTypes.EventScriptCompleted)
	require.NotNil(t, ev)
	assert.Equal(t, "failed", ev.Details["result_code"])
	assert.NoError(t, reportErr)
	assert.True(t, bounded)
}

func TestStewardRemove_OtherVerbsEventsUnchanged(t *testing.T) {
	f := newActionFixture(t)
	require.NoError(t, f.run(f.signedAction(t, "service.start", "service", "nginx", nil)))
	assert.Equal(t, map[string]interface{}{"execution_id": "exec-1", "exit_code": 0, "result_code": "ok"}, f.lastEvent(t).Details)
}

func TestStewardRemove_StartIsNotConcurrent(t *testing.T) {
	f := newRemoveFixture(t, removeOpts{})
	f.remover.entered = make(chan struct{}, 2)
	f.remover.proceed = make(chan struct{})
	first := f.sign(t, removeCommand(removeParams("steward-test")))
	second := f.sign(t, removeCommand(removeParams("steward-test")))

	require.NoError(t, f.h.HandleCommand(context.Background(), first))
	require.NoError(t, f.h.HandleCommand(context.Background(), second))
	<-f.remover.entered
	select {
	case <-f.remover.entered:
		t.Error("a second Start ran while the first had not returned")
	case <-time.After(500 * time.Millisecond):
	}
	close(f.remover.proceed)
	f.h.Wait()

	started, released, _ := f.remover.state()
	assert.Len(t, started, 2)
	assert.Equal(t, 2, released)
}

// lockedRemove builds a removal signed by the controller of a locked harness,
// with a person's envelope for the devices targets when any are given.
func lockedRemove(t *testing.T, lh *lockedHarness, id string, targets ...string) *cpTypes.SignedCommand {
	t.Helper()
	params := removeParams(lockedStewardID)
	if len(targets) > 0 {
		content := testActionContent(t, operatorpayload.Action{Verb: "steward.remove", TargetKind: "steward", TargetName: lockedStewardID, Parameters: map[string]string{}})
		for k, v := range signedActionParams(t, lh.fx.operator, content, targets, sigTestNonce(t), time.Now().Add(time.Minute)) {
			params[k] = v
		}
	}
	return lh.fx.sign(t, lockedCmd(id, cpTypes.CommandStewardAction, params))
}

func newLockedRemoveHarness(t *testing.T) (*lockedHarness, *recordingRemover) {
	t.Helper()
	lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
	remover := &recordingRemover{}
	lh.h.SetRemover(remover)
	return lh, remover
}

func TestStewardRemove_LockedWithoutProofRefused(t *testing.T) {
	lh, remover := newLockedRemoveHarness(t)
	err := lh.handle(lockedRemove(t, lh, "rm-unproven"))
	require.ErrorIs(t, err, ErrUnauthenticatedCommand)
	lh.h.Wait()
	started, _, _ := remover.state()
	assert.Empty(t, started)
}

// The exception itself refuses a locked handler, whatever let the command reach it.
func TestStewardRemove_LockedHandlerHasNoException(t *testing.T) {
	lh, remover := newLockedRemoveHarness(t)
	cmd := &lockedRemove(t, lh, "rm-direct").Command
	err := lh.h.handleStewardAction(context.Background(), cmd, lh.ctrl, newPlatformProcessController())
	require.ErrorIs(t, err, ErrUnauthenticatedCommand)
	started, _, _ := remover.state()
	assert.Empty(t, started)
}

func TestStewardRemove_LockedWithPersonProofRuns(t *testing.T) {
	lh, remover := newLockedRemoveHarness(t)
	require.NoError(t, lh.handle(lockedRemove(t, lh, "rm-proven", lockedStewardID)))
	lh.h.Wait()
	started, released, _ := remover.state()
	assert.Equal(t, []string{"exec-remove"}, started)
	assert.Equal(t, 1, released)
}

func TestStewardRemove_LockedProofForAnotherDeviceRefused(t *testing.T) {
	lh, remover := newLockedRemoveHarness(t)
	require.NoError(t, lh.handle(lockedRemove(t, lh, "rm-other", "steward-other")))
	lh.h.Wait()
	requireRefused(t, remover, lh.events())
}

// completions are the results the handler sent.
func completions(events []*cpTypes.Event) []*cpTypes.Event {
	return slices.DeleteFunc(slices.Clone(events), func(e *cpTypes.Event) bool { return e.Type != cpTypes.EventScriptCompleted })
}

// lockable gives the handler of f a locked state that lock sets.
func lockable(f *removeFixture) (lock func()) {
	var locked atomic.Bool
	f.h.SetRemovalHost(RemovalHost{Locked: locked.Load})
	return func() { locked.Store(true) }
}

func TestStewardRemove_WithoutProofRefusedOnceLocked(t *testing.T) {
	f := newRemoveFixture(t, removeOpts{})
	lockable(f)()

	f.send(t, removeParams("steward-test"))

	started, released, _ := f.remover.state()
	assert.Empty(t, started)
	assert.Zero(t, released)
	done := completions(f.events())
	require.Len(t, done, 1)
	assert.Equal(t, "failed", done[0].Details["result_code"])
	assert.Contains(t, done[0].Details["reason"], "locked")
}

func TestStewardRemove_LockedWhileItStartsDiscardsTheJob(t *testing.T) {
	f := newRemoveFixture(t, removeOpts{})
	f.remover.onStart = lockable(f)
	f.remover.discardErr = errors.New("a task stays")

	f.send(t, removeParams("steward-test"))

	_, released, log := f.remover.state()
	assert.Zero(t, released)
	assert.Equal(t, []string{"discard", "report"}, log)
	done := completions(f.events())
	require.Len(t, done, 1)
	assert.Equal(t, "failed", done[0].Details["result_code"])
	assert.Contains(t, done[0].Details["reason"], "locked")
	assert.Contains(t, done[0].Details["reason"], "a task stays")
}

func TestStewardRemove_LockedWhileTheStartIsReportedDiscardsTheJob(t *testing.T) {
	var lock func()
	f := newRemoveFixture(t, removeOpts{onCompletion: func(context.Context) { lock() }})
	lock = lockable(f)

	f.send(t, removeParams("steward-test"))

	_, released, log := f.remover.state()
	assert.Zero(t, released)
	assert.Equal(t, []string{"report", "discard", "report"}, log)
	done := completions(f.events())
	require.Len(t, done, 2)
	assert.Equal(t, "ok", done[0].Details["result_code"])
	assert.Equal(t, "failed", done[1].Details["result_code"])
}

func TestStewardRemove_LockedWhileItJoinedARunningRemovalSaysSo(t *testing.T) {
	f := newRemoveFixture(t, removeOpts{})
	f.remover.onStart = lockable(f)
	f.remover.discardErr = stewardremoval.ErrStillRunning

	f.send(t, removeParams("steward-test"))

	done := completions(f.events())
	require.Len(t, done, 1)
	assert.Equal(t, "failed", done[0].Details["result_code"])
	assert.Contains(t, done[0].Details["reason"], "locked")
	assert.Contains(t, done[0].Details["reason"], "earlier removal is still running")
	assert.NotContains(t, done[0].Details["reason"], "removes nothing;")
}

// A removal that a person signed runs also on a locked device.
func TestStewardRemove_SignedRemovalIgnoresTheLockedState(t *testing.T) {
	f := newRemoveFixture(t, removeOpts{})
	lockable(f)()

	f.send(t, f.prove(t, removeParams("steward-test"), "steward.remove", "steward-test", "steward-test"))

	f.requireStarted(t)
}
