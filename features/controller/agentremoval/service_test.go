// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package agentremoval_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/agentremoval"
	cpInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

type state = business.StewardRemovalState

const (
	pending   = business.StewardRemovalPending
	signing   = business.StewardRemovalSigning
	sentState = business.StewardRemovalSent
	started   = business.StewardRemovalStarted
	finished  = business.StewardRemovalFinished
	failed    = business.StewardRemovalFailed
	cancelled = business.StewardRemovalCancelled
)

func TestRequest_ConnectedStewardIsSentAtOnce(t *testing.T) {
	f := newFixture(t)
	f.ready()
	removal := f.request(agentremoval.Signature{Params: map[string]interface{}{"nonce": "n"}})

	assert.Equal(t, sentState, removal.State)
	assert.Equal(t, 1, removal.Sends)
	assert.Equal(t, "alice", removal.RequestedBy)
	assert.True(t, stewardremoval.ValidExecutionID(removal.ID))
	require.Len(t, f.plane.all(), 1)
	got := f.plane.all()[0]
	assert.Equal(t, fmt.Sprintf("%s.%d", removal.ID, removal.Revision), got.command.ID)
	assert.Equal(t, cpTypes.CommandStewardAction, got.command.Type)
	assert.Equal(t, map[string]interface{}{
		"execution_id": removal.ID,
		"verb":         "steward.remove",
		"target":       map[string]string{"kind": "steward", "name": stewardID},
		"parameters":   map[string]string{},
	}, got.command.Params, "an unlocked steward gets no proof")
	assert.Empty(t, got.origin)
	assert.Equal(t, []state{pending, sentState}, f.states())
}

func TestRequest_DisconnectedStewardWaits(t *testing.T) {
	f := newFixture(t)
	removal := f.request(agentremoval.Signature{})
	assert.Equal(t, pending, removal.State, "nothing is known about the steward")
	assert.Empty(t, f.plane.all())

	f.ready()
	f.deliver()
	assert.Equal(t, sentState, f.removal().State)
	assert.Equal(t, removal.ID, f.removal().ID)
}

// The durable record says the steward can remove itself, so the publisher is
// tried: another node may hold the stream. Here no node does.
func TestRequest_DurableCapabilitiesAndNoConnection(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	require.NoError(t, f.store.ResetCapabilities(ctx, stewardID, "conn-0"))
	applied, err := f.store.DeclareCapabilities(ctx, stewardID, "conn-0", business.StewardCapabilityRecord{
		State: business.StewardCapabilityDeclared, Features: []string{cpTypes.FeatureRemoteRemoval},
	})
	require.NoError(t, err)
	require.True(t, applied)

	removal := f.request(agentremoval.Signature{})
	assert.Equal(t, pending, removal.State)
	assert.Equal(t, "the device is not connected", removal.Reason)
	assert.Zero(t, removal.Sends)
	assert.Len(t, f.plane.all(), 1)

	f.attach() // another node's stream, as far as this node's registry knows
	f.deliver()
	assert.Equal(t, sentState, f.removal().State)
	assert.Equal(t, fmt.Sprintf("%s.%d", removal.ID, f.removal().Revision), f.plane.all()[1].command.ID)
}

func TestRequest_SendFailures(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.plane.failWith(errors.New("stream broke: secret detail"))
	removal := f.request(agentremoval.Signature{})
	assert.Equal(t, pending, removal.State)
	assert.Equal(t, "the command could not be sent", removal.Reason)

	require.Error(t, f.service.Deliver(context.Background(), stewardID))

	f.plane.failWith(errors.Join(cpInterfaces.ErrStewardNotConnected, cpInterfaces.ErrDeliveryOutcomeUnknown))
	f.deliver()
	assert.Equal(t, sentState, f.removal().State, "an unknown outcome stays sent")
}

func TestRequest_RetiredSteward(t *testing.T) {
	f := newFixture(t)
	f.status(business.StewardStatusDeregistered)
	_, err := f.service.Request(context.Background(), f.record(), agentremoval.Signature{Principal: "alice"})
	require.ErrorIs(t, err, agentremoval.ErrRetired)
	assert.Nil(t, f.removal())
}

func TestRequest_AgainResendsTheOpenRemoval(t *testing.T) {
	f := newFixture(t)
	f.ready()
	first := f.request(agentremoval.Signature{})
	second := f.request(agentremoval.Signature{Principal: "carol"})
	assert.Equal(t, first.ID, second.ID)
	assert.Equal(t, "alice", second.RequestedBy)
	assert.Equal(t, 1, second.Sends, "a request starts the count again")
	sent := f.plane.all()
	require.Len(t, sent, 2)
	assert.NotEqual(t, sent[0].command.ID, sent[1].command.ID, "the steward drops a repeated command ID")

	f.event(result(first.ID, "ok", ""))
	startedAt := *f.removal().StartedAt
	f.clock.add(time.Second)
	third := f.request(agentremoval.Signature{})
	assert.Equal(t, started, third.State, "a started removal stays started")
	assert.Equal(t, startedAt, *third.StartedAt)
	assert.Len(t, f.plane.all(), 3)

	f.plane.failWith(errors.New("broken"))
	assert.Equal(t, started, f.request(agentremoval.Signature{}).State)
}

// The job of a failed removal may still finish on the device, and then reports
// under the ID it was started with.
func TestRequest_AfterAFailedRemovalKeepsItsID(t *testing.T) {
	f := newFixture(t)
	f.ready()
	first := f.request(agentremoval.Signature{})
	f.event(result(first.ID, "failed", "disk full"))
	f.clock.add(time.Minute)
	second := f.request(agentremoval.Signature{Principal: "carol"})
	assert.Equal(t, first.ID, second.ID)
	assert.Equal(t, sentState, second.State)
	assert.Equal(t, 1, second.Sends)
	assert.Equal(t, "carol", second.RequestedBy)
	assert.True(t, second.RequestedAt.After(first.RequestedAt))
	assert.Empty(t, second.Reason)
	assert.Nil(t, second.EndedAt)

	stored, err := f.service.Report(context.Background(), f.record().ID,
		stewardremoval.Report{ExecutionID: first.ID, Outcome: stewardremoval.OutcomeFinished})
	require.NoError(t, err)
	assert.Equal(t, business.StewardRemovalFinished, stored.State)
}

func TestRequest_AfterACancelledRemovalIsANewOne(t *testing.T) {
	f := newFixture(t)
	first := f.request(agentremoval.Signature{})
	require.NoError(t, f.service.Withdraw(context.Background(), f.record().ID, "test", agentremoval.Controller()))
	assert.NotEqual(t, first.ID, f.request(agentremoval.Signature{}).ID)
}

func TestRequest_Concurrent(t *testing.T) {
	f := newFixture(t)
	f.ready()
	record := f.record()
	var wg sync.WaitGroup
	ids := make([]string, 2)
	for i := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			removal, err := f.service.Request(context.Background(), record, agentremoval.Signature{Principal: "alice"})
			if assert.NoError(t, err) {
				ids[i] = removal.ID
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, ids[0], ids[1])
	assert.NotEmpty(t, f.plane.all())
}

func TestDeliver_TwoNodesSendOnce(t *testing.T) {
	for range 20 {
		f := newFixture(t)
		f.request(agentremoval.Signature{})
		f.ready()
		other := f.newService(f.publisher)
		var wg sync.WaitGroup
		for _, service := range []*agentremoval.Service{f.service, other} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				assert.NoError(t, service.OnConnect(context.Background(), stewardID))
			}()
		}
		wg.Wait()
		require.Len(t, f.plane.all(), 1)
		require.Equal(t, 1, f.removal().Sends)
	}
}

func TestDeliver_NothingToDo(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.deliver()
	assert.Nil(t, f.removal())
	require.NoError(t, f.service.Deliver(context.Background(), "unknown-steward"))
	assert.Empty(t, f.plane.all())
}

func TestDeliver_ResendLimits(t *testing.T) {
	f := newFixture(t)
	f.ready()
	removal := f.request(agentremoval.Signature{})

	f.clock.add(time.Minute)
	f.deliver()
	assert.Len(t, f.plane.all(), 1, "sent a minute ago")
	f.clock.add(time.Second)
	f.deliver()
	assert.Len(t, f.plane.all(), 2)

	f.event(result(removal.ID, "ok", ""))
	f.clock.add(15 * time.Minute)
	f.deliver()
	assert.Len(t, f.plane.all(), 2, "started 15 minutes ago")
	f.clock.add(time.Second)
	f.deliver()
	assert.Len(t, f.plane.all(), 3)
	assert.Equal(t, started, f.removal().State)
	f.deliver()
	assert.Len(t, f.plane.all(), 3, "the last send counts too")
}

func TestDeliver_GivesUpAfterTenSends(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.request(agentremoval.Signature{})
	for range 9 {
		f.clock.add(2 * time.Minute)
		f.deliver()
	}
	require.Len(t, f.plane.all(), 10)

	f.clock.add(2 * time.Minute)
	f.deliver()
	removal := f.removal()
	assert.Equal(t, failed, removal.State)
	assert.Equal(t, "the device did not confirm the removal", removal.Reason)
	assert.NotNil(t, removal.EndedAt)
	assert.Len(t, f.plane.all(), 10)

	assert.Equal(t, 1, f.request(agentremoval.Signature{}).Sends, "a person's request starts the count again")
	f.clock.add(2 * time.Minute)
	f.deliver()
	assert.Equal(t, sentState, f.removal().State)
}

// A removal whose command did not go out is sent whatever the count is.
func TestDeliver_PendingIsSentPastTheLimit(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.plane.failWith(cpInterfaces.ErrStewardNotConnected)
	f.request(agentremoval.Signature{})
	for range 11 {
		f.deliver()
	}
	f.plane.failWith(nil)
	f.deliver()
	assert.Equal(t, sentState, f.removal().State)
	assert.Equal(t, 1, f.removal().Sends, "a command that did not go out does not count")
}

func TestUnsupportedThenUpgraded(t *testing.T) {
	f := newFixture(t)
	f.connect()
	removal := f.request(agentremoval.Signature{})
	assert.Equal(t, pending, removal.State)
	assert.Equal(t, "the steward must be upgraded before it can remove itself", removal.Reason)
	f.deliver()
	assert.Equal(t, removal.Revision, f.removal().Revision, "an unchanged reason is not written again")
	assert.Empty(t, f.plane.all())

	f.declare(cpTypes.FeatureRemoteRemoval)
	f.deliver()
	assert.Equal(t, sentState, f.removal().State)
	assert.Empty(t, f.removal().Reason)
}

func TestLocked(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.status(business.StewardStatusTampered)

	removal := f.request(agentremoval.Signature{})
	assert.Equal(t, signing, removal.State, "no signature")
	f.deliver()
	assert.Empty(t, f.plane.all(), "a connect signs nothing")

	removal = f.request(proof())
	assert.Equal(t, sentState, removal.State)
	require.Len(t, f.plane.all(), 1)
	got := f.plane.all()[0]
	assert.Equal(t, "bob", got.origin)
	assert.Equal(t, "n-1", got.command.Params["nonce"])
	assert.Equal(t, "steward.remove", got.command.Params["verb"], "a proof replaces no fixed param")

	f.clock.add(2 * time.Minute)
	f.deliver()
	assert.Equal(t, signing, f.removal().State, "a resend needs a new signature")
	assert.Len(t, f.plane.all(), 1)

	f.status(business.StewardStatusActive)
	f.deliver()
	assert.Equal(t, sentState, f.removal().State)
	assert.Empty(t, f.plane.all()[1].origin, "a connect never has the operator marker")
	assert.NotContains(t, f.plane.all()[1].command.Params, "nonce")
}

func TestLocked_NotConnectedWaitsForASignature(t *testing.T) {
	f := newFixture(t)
	f.status(business.StewardStatusTampered)
	assert.Equal(t, signing, f.request(proof()).State)

	f.ready()
	f.plane.failWith(cpInterfaces.ErrStewardNotConnected)
	assert.Equal(t, signing, f.request(proof()).State)
}

func TestLocks_BetweenRequestAndConnect(t *testing.T) {
	f := newFixture(t)
	f.request(agentremoval.Signature{})
	f.status(business.StewardStatusTampered)
	f.ready()
	f.deliver()
	assert.Equal(t, signing, f.removal().State)
	assert.Empty(t, f.plane.all())
}

func TestHandleEvent_Answers(t *testing.T) {
	cases := []struct {
		name   string
		event  func(id string) *cpTypes.Event
		state  state
		reason string
	}{
		{"ok", func(id string) *cpTypes.Event { return result(id, "ok", "") }, started, ""},
		{"unsupported", func(id string) *cpTypes.Event { return result(id, "unsupported", "no\njob") }, failed, "no job"},
		{"failed", func(id string) *cpTypes.Event { return result(id, "failed", "") }, failed, "the device could not start the removal"},
		{"refused", func(id string) *cpTypes.Event { return refusal(id, "unknown verb") }, failed, "unknown verb"},
		{"by command ID", func(id string) *cpTypes.Event {
			event := result(id, "ok", "")
			delete(event.Details, "execution_id")
			return event
		}, started, ""},
		{"unknown code", func(id string) *cpTypes.Event { return result(id, "other", "") }, sentState, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.ready()
			removal := f.request(agentremoval.Signature{})
			f.event(tc.event(removal.ID))
			assert.Equal(t, tc.state, f.removal().State)
			assert.Equal(t, tc.reason, f.removal().Reason)
		})
	}
}

func TestHandleEvent_RefusalOfALockedSteward(t *testing.T) {
	f := newFixture(t)
	f.ready()
	removal := f.request(agentremoval.Signature{})
	f.status(business.StewardStatusTampered)
	f.event(refusal(removal.ID, "envelope required"))
	assert.Equal(t, signing, f.removal().State)
	revision := f.removal().Revision
	f.event(refusal(removal.ID, "envelope required"))
	assert.Equal(t, revision, f.removal().Revision)
}

func TestHandleEvent_RefusalLeavesAStartedRemoval(t *testing.T) {
	f := newFixture(t)
	f.ready()
	removal := f.request(agentremoval.Signature{})
	f.event(result(removal.ID, "ok", ""))
	f.event(refusal(removal.ID, "duplicate"))
	assert.Equal(t, started, f.removal().State)
}

func TestHandleEvent_Ignored(t *testing.T) {
	f := newFixture(t)
	f.ready()
	removal := f.request(agentremoval.Signature{})
	require.NoError(t, f.store.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: "steward-2", TenantID: "tenant-b", Status: business.StewardStatusActive,
	}))
	other := result(removal.ID, "failed", "x")
	other.StewardID = "steward-2"
	wrongType := result(removal.ID, "failed", "x")
	wrongType.Type = cpTypes.EventCommandCompleted
	noSteward := result(removal.ID, "failed", "x")
	noSteward.StewardID = ""
	unknown := result(removal.ID, "failed", "x")
	unknown.StewardID = "nobody"
	for _, event := range []*cpTypes.Event{nil, other, wrongType, noSteward, unknown,
		result("another-removal", "failed", "x"),
		{Type: cpTypes.EventScriptCompleted, StewardID: stewardID, CommandID: "c1", Details: map[string]interface{}{"execution_id": removal.ID}},
	} {
		f.event(event)
	}
	assert.Equal(t, removal.Revision, f.removal().Revision)
	record, err := f.store.GetSteward(context.Background(), "steward-2")
	require.NoError(t, err)
	assert.Nil(t, record.Removal)
}

func TestReport(t *testing.T) {
	f := newFixture(t)
	f.ready()
	removal := f.request(agentremoval.Signature{})
	ctx := context.Background()

	broken := stewardremoval.Report{ExecutionID: removal.ID, Outcome: stewardremoval.OutcomeFailed, Reason: "locked file", Left: []string{"a log"}}
	got, err := f.service.Report(ctx, stewardID, broken)
	require.NoError(t, err)
	assert.Equal(t, failed, got.State)
	assert.Equal(t, []string{"a log"}, got.Left)
	again, err := f.service.Report(ctx, stewardID, broken)
	require.NoError(t, err)
	assert.Equal(t, got.Revision, again.Revision, "a replay writes nothing")

	done := stewardremoval.Report{ExecutionID: removal.ID, Outcome: stewardremoval.OutcomeFinished}
	got, err = f.service.Report(ctx, stewardID, done)
	require.NoError(t, err)
	assert.Equal(t, finished, got.State, "also from failed")
	assert.Empty(t, got.Reason)
	assert.NotNil(t, got.EndedAt)

	for _, late := range []stewardremoval.Report{done, broken} {
		again, err = f.service.Report(ctx, stewardID, late)
		require.NoError(t, err)
		assert.Equal(t, got.Revision, again.Revision)
	}
	f.event(result(removal.ID, "ok", ""))
	f.event(refusal(removal.ID, "x"))
	assert.Equal(t, finished, f.removal().State, "finished never goes back")
}

func TestReport_AcceptedBeforeAnySend(t *testing.T) {
	f := newFixture(t)
	removal := f.request(agentremoval.Signature{})
	got, err := f.service.Report(context.Background(), stewardID,
		stewardremoval.Report{ExecutionID: removal.ID, Outcome: stewardremoval.OutcomeFinished})
	require.NoError(t, err)
	assert.Equal(t, finished, got.State)
}

func TestReport_Unknown(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	report := stewardremoval.Report{ExecutionID: "nothing", Outcome: stewardremoval.OutcomeFinished}
	for _, id := range []string{stewardID, "nobody"} {
		_, err := f.service.Report(ctx, id, report)
		assert.ErrorIs(t, err, agentremoval.ErrUnknownRemoval)
	}
	f.request(agentremoval.Signature{})
	_, err := f.service.Report(ctx, stewardID, report)
	assert.ErrorIs(t, err, agentremoval.ErrUnknownRemoval)
	_, err = f.service.Report(ctx, stewardID, stewardremoval.Report{})
	assert.Error(t, err)
}

func TestWithdraw(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	require.NoError(t, f.service.Withdraw(ctx, stewardID, "none yet", agentremoval.Controller()))
	require.NoError(t, f.service.Withdraw(ctx, "nobody", "x", agentremoval.Controller()))
	f.request(agentremoval.Signature{})
	require.NoError(t, f.service.Withdraw(ctx, stewardID, "changed\nmy mind", agentremoval.Person("alice")))
	assert.Equal(t, cancelled, f.removal().State)
	assert.Equal(t, "changed my mind", f.removal().Reason)

	f.ready()
	f.request(agentremoval.Signature{})
	require.NoError(t, f.service.Withdraw(ctx, stewardID, "too late", agentremoval.Person("alice")))
	assert.Equal(t, failed, f.removal().State, "what a sent command did is not known")
	assert.Equal(t, "too late; what happened on the device is not known", f.removal().Reason)

	revision := f.removal().Revision
	require.NoError(t, f.service.Withdraw(ctx, stewardID, "again", agentremoval.Controller()))
	assert.Equal(t, revision, f.removal().Revision, "an ended removal is left")
}

// busyStore writes a competing revision to the real store ahead of the first
// losses writes, as another node that keeps writing first does.
type busyStore struct {
	business.StewardStore
	losses int
}

func (s *busyStore) CompareAndSetRemoval(ctx context.Context, id string, revision int64, next business.StewardRemoval) (*business.StewardRemoval, bool, error) {
	if s.losses > 0 {
		s.losses--
		record, err := s.GetSteward(ctx, id)
		if err != nil {
			return nil, false, err
		}
		if _, _, err := s.StewardStore.CompareAndSetRemoval(ctx, id, revision, *record.Removal); err != nil {
			return nil, false, err
		}
	}
	return s.StewardStore.CompareAndSetRemoval(ctx, id, revision, next)
}

func TestRequest_Conflict(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.request(agentremoval.Signature{})
	f.service.Store = &busyStore{StewardStore: f.store, losses: 100}
	_, err := f.service.Request(context.Background(), f.record(), agentremoval.Signature{Principal: "alice"})
	assert.ErrorIs(t, err, agentremoval.ErrConflict)
}

// A lost write is decided again over what the other writer stored.
func TestRequest_SucceedsOnTheSecondTry(t *testing.T) {
	f := newFixture(t)
	f.ready()
	first := f.request(agentremoval.Signature{})
	store := &busyStore{StewardStore: f.store, losses: 1}
	f.service.Store = store
	removal := f.request(agentremoval.Signature{})
	assert.Zero(t, store.losses)
	assert.Equal(t, first.ID, removal.ID)
	assert.Equal(t, 1, removal.Sends)
	assert.Len(t, f.plane.all(), 2)
}

// A request without a signature leaves the signed command of a locked steward alone
// while its answer may still come, and asks for a new signature after that.
func TestLocked_UnsignedRequestLeavesASentRemoval(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.status(business.StewardStatusTampered)
	require.Equal(t, sentState, f.request(proof()).State)

	assert.Equal(t, sentState, f.request(agentremoval.Signature{}).State)
	f.clock.add(2 * time.Minute)
	assert.Equal(t, signing, f.request(agentremoval.Signature{}).State)
	assert.Len(t, f.plane.all(), 1)
}

// A request without a signature does not take back what already runs on a locked
// steward, and it does not send again.
func TestLocked_UnsignedRequestLeavesAStartedRemoval(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.event(result(f.request(agentremoval.Signature{}).ID, "ok", ""))
	require.Equal(t, started, f.removal().State)
	f.status(business.StewardStatusTampered)

	assert.Equal(t, started, f.request(agentremoval.Signature{}).State)
	assert.Len(t, f.plane.all(), 1)
}
