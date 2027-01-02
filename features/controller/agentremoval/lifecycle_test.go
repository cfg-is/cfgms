// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package agentremoval_test

import (
	"context"
	"errors"
	"strconv"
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

const signAgain = "the command did not reach the device: sign the removal again while it is connected"

func (f *fixture) actorsSeen() []agentremoval.Actor {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]agentremoval.Actor(nil), f.actors...)
}

func (f *fixture) move(tenant string) {
	f.t.Helper()
	require.NoError(f.t, f.store.UpdateStewardTenant(context.Background(), stewardID, f.record().TenantID, tenant))
}

func TestReport_CancelledRemovalIsUnknown(t *testing.T) {
	f := newFixture(t)
	removal := f.request(agentremoval.Signature{})
	require.NoError(t, f.service.Withdraw(context.Background(), stewardID, "x", agentremoval.Controller()))
	_, err := f.service.Report(context.Background(), stewardID,
		stewardremoval.Report{ExecutionID: removal.ID, Outcome: stewardremoval.OutcomeFinished})
	require.ErrorIs(t, err, agentremoval.ErrUnknownRemoval)
	assert.Equal(t, cancelled, f.removal().State)
}

// A move ends a sent removal as failed, so a connect in the new tenant sends
// nothing, and the device's late report is still recorded.
func TestMove_EndsASentRemoval(t *testing.T) {
	f := newFixture(t)
	f.ready()
	removal := f.request(agentremoval.Signature{})
	f.move("tenant-b")
	f.clock.add(time.Hour)
	f.deliver()
	assert.Len(t, f.plane.all(), 1)
	assert.Equal(t, failed, f.removal().State)

	got, err := f.service.Report(context.Background(), stewardID,
		stewardremoval.Report{ExecutionID: removal.ID, Outcome: stewardremoval.OutcomeFinished})
	require.NoError(t, err)
	assert.Equal(t, finished, got.State)
}

func TestRequest_StewardLeftTheAuthorizedTenant(t *testing.T) {
	f := newFixture(t)
	f.ready()
	authorized := f.record()
	f.move("tenant-b")
	_, err := f.service.Request(context.Background(), authorized, agentremoval.Signature{Principal: "alice"})
	require.ErrorIs(t, err, agentremoval.ErrConflict)
	assert.Nil(t, f.removal())
	assert.Empty(t, f.plane.all())
}

// racingStore runs act just before the write of a removal whose number is at.
type racingStore struct {
	business.StewardStore
	at, writes int
	act        func()
}

func (s *racingStore) CompareAndSetRemoval(ctx context.Context, id string, revision int64, next business.StewardRemoval) (*business.StewardRemoval, bool, error) {
	if s.writes++; s.writes == s.at {
		s.act()
	}
	return s.StewardStore.CompareAndSetRemoval(ctx, id, revision, next)
}

// The tenant is compared in every write of a request: the one that opens the
// removal and the claim of the send.
func TestRequest_MovedDuringTheRequest(t *testing.T) {
	for name, at := range map[string]int{"at the open": 1, "at the claim": 2} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.ready()
			f.service.Store = &racingStore{StewardStore: f.store, at: at, act: func() { f.move("tenant-b") }}
			_, err := f.service.Request(context.Background(), f.record(), agentremoval.Signature{Principal: "alice"})
			require.ErrorIs(t, err, agentremoval.ErrConflict)
			assert.Empty(t, f.plane.all())
			if at == 1 {
				assert.Nil(t, f.removal(), "nothing is written in a tenant nobody asked for it in")
				return
			}
			assert.Equal(t, cancelled, f.removal().State, "nothing stays to be sent in the new tenant")
		})
	}
}

// A steward retired after the request read it, and before the request wrote, keeps
// no open removal: the retirement found none to withdraw.
func TestRequest_RetiredDuringTheRequest(t *testing.T) {
	f := newFixture(t)
	f.ready()
	retire := func() {
		f.status(business.StewardStatusDeregistered)
		require.NoError(t, f.service.Withdraw(context.Background(), stewardID, "x", agentremoval.Controller()))
	}
	f.service.Store = &racingStore{StewardStore: f.store, at: 1, act: retire}
	_, err := f.service.Request(context.Background(), f.record(), agentremoval.Signature{Principal: "alice"})
	require.ErrorIs(t, err, agentremoval.ErrRetired)
	assert.Equal(t, cancelled, f.removal().State)
	assert.Empty(t, f.plane.all())
}

// The caller hangs up right after the removal was written for a steward that was
// retired meanwhile: nothing stays open.
func TestRequest_RetiredAndTheCallerHungUp(t *testing.T) {
	f := newFixture(t)
	record := f.record()
	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	f.service.Store = &racingStore{StewardStore: f.store, at: 1,
		act: func() { f.status(business.StewardStatusDeregistered) }}
	f.service.Record = func(context.Context, *business.StewardRecord, *business.StewardRemoval, agentremoval.Actor) { hangUp() }
	_, err := f.service.Request(ctx, record, agentremoval.Signature{Principal: "alice"})
	require.ErrorIs(t, err, agentremoval.ErrRetired)
	assert.Equal(t, cancelled, f.removal().State)
}

// followedPlane runs act right after a command went out.
type followedPlane struct {
	agentremoval.Publisher
	act func()
}

func (p followedPlane) PublishCommandWithID(ctx context.Context, commandID, id string, kind cpTypes.CommandType, params map[string]interface{}) error {
	err := p.Publisher.PublishCommandWithID(ctx, commandID, id, kind, params)
	p.act()
	return err
}

// A request whose command went out is taken, also when the steward is retired before
// the answer: the removal it returns says that the outcome is not known.
func TestRequest_RetiredAfterTheSend(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.service.Publisher = followedPlane{f.publisher, func() { f.status(business.StewardStatusDeregistered) }}
	removal, err := f.service.Request(context.Background(), f.record(), agentremoval.Signature{Principal: "alice"})
	require.NoError(t, err)
	assert.Len(t, f.plane.all(), 1)
	assert.Equal(t, failed, removal.State)
	assert.Contains(t, removal.Reason, "not known")
}

// The device reports that the agent is gone and its identity moves to another device
// before the answer: the record holds no removal any more, and the caller is told.
func TestRequest_FinishedRemovalDroppedBeforeTheAnswer(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.service.Publisher = followedPlane{f.publisher, func() {
		ctx := context.Background()
		_, err := f.service.Report(ctx, stewardID,
			stewardremoval.Report{ExecutionID: f.removal().ID, Outcome: stewardremoval.OutcomeFinished})
		require.NoError(t, err)
		require.NoError(t, f.store.RebindStewardIdentity(ctx, stewardID, "device-new", []byte("new"), "file", ""))
	}}
	removal, err := f.service.Request(context.Background(), f.record(), agentremoval.Signature{Principal: "alice"})
	require.ErrorIs(t, err, agentremoval.ErrConflict)
	assert.Nil(t, removal)
	assert.Nil(t, f.removal())
}

// A locked steward that did not answer the first command and is not connected for the
// second one waits for a signature again. Nothing says that a second one was sent.
func TestLocked_SecondSendThatDidNotHappen(t *testing.T) {
	f := newFixture(t)
	f.status(business.StewardStatusTampered)
	f.ready()
	require.Equal(t, sentState, f.request(proof()).State)
	f.clock.add(2 * time.Minute)
	f.deliver()
	require.Equal(t, signing, f.removal().State)

	f.plane.failWith(cpInterfaces.ErrStewardNotConnected)
	removal := f.request(proof())
	assert.Equal(t, signing, removal.State)
	assert.Equal(t, signAgain, removal.Reason)
	assert.True(t, removal.CommandSent(), "the first command may still end in a removal")
	sends := 0
	for _, state := range f.states() {
		if state == sentState {
			sends++
		}
	}
	assert.Equal(t, 1, sends)
}

// The reason of a locked steward goes when it is no longer locked.
func TestUnlockedStewardOfUnknownBuildHasNoReason(t *testing.T) {
	f := newFixture(t)
	f.status(business.StewardStatusTampered)
	f.request(agentremoval.Signature{})
	require.Equal(t, signing, f.removal().State)
	f.status(business.StewardStatusActive)
	f.deliver()
	assert.Equal(t, pending, f.removal().State)
	assert.Empty(t, f.removal().Reason)
}

// An answer to a command whose send looked failed proves that it was sent. What
// ends the next request with the same ID says so.
func TestAnswerAfterAFailedSendCountsAsSent(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.plane.failWith(errors.New("the stream broke"))
	removal := f.request(agentremoval.Signature{})
	require.Equal(t, pending, removal.State)
	f.event(result(removal.ID, "ok", ""))
	f.event(result(removal.ID, "failed", "busy"))
	require.Equal(t, failed, f.removal().State)

	require.Equal(t, removal.ID, f.request(agentremoval.Signature{}).ID)
	require.NoError(t, f.service.Withdraw(context.Background(), stewardID, "x", agentremoval.Controller()))
	assert.Equal(t, failed, f.removal().State, "what happened on the device is not known")
}

// A steward that is no longer locked waits for its connection, not for a signature,
// also when the send at its connect failed. The change is audited.
func TestUnlockedStewardWaitsForItsConnectionAfterAFailedSend(t *testing.T) {
	f := newFixture(t)
	f.status(business.StewardStatusTampered)
	f.request(agentremoval.Signature{})
	f.status(business.StewardStatusActive)
	f.ready()
	f.plane.failWith(errors.New("the stream broke"))
	require.Equal(t, signing, f.removal().State)
	require.Error(t, f.service.Deliver(context.Background(), stewardID))
	assert.Equal(t, pending, f.removal().State)
	states := f.states()
	assert.Equal(t, pending, states[len(states)-1])
}

func TestLocked_StartedStaysStarted(t *testing.T) {
	f := newFixture(t)
	f.ready()
	removal := f.request(agentremoval.Signature{})
	f.event(result(removal.ID, "ok", ""))
	f.status(business.StewardStatusTampered)
	f.clock.add(time.Hour)
	f.deliver()
	assert.Equal(t, started, f.removal().State)
	assert.Len(t, f.plane.all(), 1)

	worn := f.removal().Clone()
	worn.Sends = 10
	_, applied, err := f.store.CompareAndSetRemoval(context.Background(), stewardID, worn.Revision, *worn)
	require.NoError(t, err)
	require.True(t, applied)
	f.deliver()
	assert.Equal(t, failed, f.removal().State, "the give-up still applies")
	actors := f.actorsSeen()
	assert.Equal(t, agentremoval.Controller(), actors[len(actors)-1], "the controller gives up, not the steward")
}

func TestSendFailure_AfterAnEarlierSendStaysSent(t *testing.T) {
	f := newFixture(t)
	f.ready()
	first := f.request(agentremoval.Signature{})
	require.NotNil(t, first.SentAt)
	f.clock.add(2 * time.Minute)
	f.plane.failWith(cpInterfaces.ErrStewardNotConnected)
	f.deliver()
	got := f.removal()
	assert.Equal(t, sentState, got.State)
	assert.Equal(t, *first.SentAt, *got.SentAt)
	assert.Equal(t, first.SentRevision, got.SentRevision)
	assert.Equal(t, first.Sends, got.Sends, "only a send counts")

	f.plane.failWith(nil)
	f.event(result(first.ID, "ok", ""))
	f.clock.add(time.Hour)
	before := f.removal()
	f.plane.failWith(cpInterfaces.ErrStewardNotConnected)
	f.deliver()
	assert.Equal(t, started, f.removal().State)
	assert.Equal(t, *before.SentAt, *f.removal().SentAt, "a started removal keeps its earlier send too")
}

func TestSendFailure_FirstSendIsUnsentAgain(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.plane.failWith(cpInterfaces.ErrStewardNotConnected)
	removal := f.request(agentremoval.Signature{})
	assert.Equal(t, pending, removal.State)
	assert.Nil(t, removal.SentAt)
	assert.Zero(t, removal.SentRevision)
}

// removal_sent is audited only for a command that went out, and taking a claim
// back writes no event.
func TestAudit_OnlyAPublishedCommandIsSent(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.plane.failWith(errors.New("broken"))
	f.request(agentremoval.Signature{})
	assert.Equal(t, []state{pending}, f.states())

	f.plane.failWith(errors.Join(cpInterfaces.ErrStewardNotConnected, cpInterfaces.ErrDeliveryOutcomeUnknown))
	f.deliver()
	assert.Equal(t, []state{pending, sentState}, f.states())
	assert.Equal(t, []agentremoval.Actor{agentremoval.Person("alice"), agentremoval.Controller()}, f.actorsSeen())
}

func TestAudit_LockedSendNotMadeAsksForASignature(t *testing.T) {
	f := newFixture(t)
	f.status(business.StewardStatusTampered)
	f.ready()
	f.plane.failWith(cpInterfaces.ErrStewardNotConnected)
	removal := f.request(proof())
	assert.Equal(t, signing, removal.State)
	assert.Equal(t, signAgain, removal.Reason)
	assert.Equal(t, []state{pending, signing}, f.states())
}

func TestLocked_SignedForAStewardOfUnknownSupport(t *testing.T) {
	f := newFixture(t)
	f.status(business.StewardStatusTampered)
	removal := f.request(proof())
	assert.Equal(t, signing, removal.State)
	assert.Equal(t, signAgain, removal.Reason)
}

// The failure of a command before the last one says nothing about the last one.
func TestHandleEvent_OutdatedFailure(t *testing.T) {
	f := newFixture(t)
	f.ready()
	first := f.request(agentremoval.Signature{})
	second := f.request(agentremoval.Signature{})
	require.Greater(t, second.SentRevision, first.SentRevision)
	old := first.ID + "." + strconv.FormatInt(first.SentRevision, 10)

	refused := refusal(first.ID, "duplicate")
	refused.CommandID = old
	answered := result(first.ID, "failed", "x")
	answered.CommandID = old
	f.event(refused)
	f.event(answered)
	assert.Equal(t, sentState, f.removal().State)

	current := result(first.ID, "failed", "x")
	current.CommandID = first.ID + "." + strconv.FormatInt(second.SentRevision, 10)
	f.event(current)
	assert.Equal(t, failed, f.removal().State)
}

func TestHandleEvent_FailureWithoutARevision(t *testing.T) {
	f := newFixture(t)
	f.ready()
	removal := f.request(agentremoval.Signature{})
	f.event(&cpTypes.Event{Type: cpTypes.EventScriptCompleted, StewardID: stewardID,
		Details: map[string]interface{}{"execution_id": removal.ID, "verb": "steward.remove", "result_code": "failed"}})
	assert.Equal(t, failed, f.removal().State)
}

// A finished removal of a steward that is still registered is not replaced.
func TestRequest_FinishedRemovalIsReturned(t *testing.T) {
	f := newFixture(t)
	f.ready()
	first := f.request(agentremoval.Signature{})
	done, err := f.service.Report(context.Background(), stewardID,
		stewardremoval.Report{ExecutionID: first.ID, Outcome: stewardremoval.OutcomeFinished})
	require.NoError(t, err)

	got := f.request(agentremoval.Signature{Principal: "carol"})
	assert.Equal(t, done, got)
	assert.Len(t, f.plane.all(), 1)
}

var errDisk = errors.New("disk full")

// brokenWrites reads the real store and fails every removal write.
type brokenWrites struct{ agentremoval.Store }

func (brokenWrites) CompareAndSetRemoval(context.Context, string, int64, business.StewardRemoval) (*business.StewardRemoval, bool, error) {
	return nil, false, errDisk
}

func TestStoreWriteErrors(t *testing.T) {
	f := newFixture(t)
	f.ready()
	removal := f.request(agentremoval.Signature{})
	f.service.Store = brokenWrites{f.store}
	ctx := context.Background()
	assert.ErrorIs(t, f.service.HandleEvent(ctx, result(removal.ID, "ok", "")), errDisk)
	assert.ErrorIs(t, f.service.Withdraw(ctx, stewardID, "x", agentremoval.Controller()), errDisk)
}

// A request after a failed removal keeps its ID, whose job may still end on the
// device: what ends the request before its own command does not say that nothing was
// sent, and a late answer to the earlier command does not end it.
func TestRequest_AfterAFailedRemovalKnowsTheEarlierCommand(t *testing.T) {
	f := newFixture(t)
	client := f.ready()
	first := f.request(agentremoval.Signature{})
	old := result(first.ID, "failed", "disk full")
	old.CommandID = first.ID + "." + strconv.FormatInt(first.SentRevision, 10)
	f.event(old)
	require.NoError(t, client.Stop(context.Background()))

	second := f.request(agentremoval.Signature{})
	require.Equal(t, first.ID, second.ID)
	require.Equal(t, business.StewardRemovalPending, second.State)
	f.event(old)
	assert.Equal(t, business.StewardRemovalPending, f.removal().State)

	require.NoError(t, f.service.Withdraw(context.Background(), stewardID, "decommissioned", agentremoval.Person("alice")))
	assert.Equal(t, failed, f.removal().State)
	stored, err := f.service.Report(context.Background(), stewardID,
		stewardremoval.Report{ExecutionID: first.ID, Outcome: stewardremoval.OutcomeFinished})
	require.NoError(t, err)
	assert.Equal(t, finished, stored.State)
}
