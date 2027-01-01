// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
//
// publish/begin names the published callers a publish stops. These tests drive the real
// publish ceremony, trigger manager and run routes (shareFixture).
package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// stoppedCallersFixture is a tenant where child binds leaf@1.0.0 and a newer leaf has
// been published since, so publishing child again changes what it binds. mid calls
// child, top calls mid, side calls child and bystander calls only leaf.
type stoppedCallersFixture struct {
	*shareFixture
	triggers *trigger.TriggerManagerImpl
	stored   business.TriggerStore
}

func newStoppedCallersFixture(t *testing.T) *stoppedCallersFixture {
	t.Helper()
	f := &stoppedCallersFixture{shareFixture: newShareFixture(t)}
	f.triggers = trigger.NewControllerTriggerManager(nil, &recordingWorkflowTrigger{})
	f.stored = pkgtesting.SetupTestStorage(t).GetTriggerStore()
	f.triggers.SetPersistence(f.stored, f.srv.secretStore)
	f.handler.triggerManager = f.triggers
	f.store(t, mrMSP, "leaf", "1.0.0", versionStep("1.0.0"))
	f.publish(t, mrMSP, "leaf", "1.0.0")
	for _, c := range [][2]string{{"child", "leaf"}, {"mid", "child"}, {"top", "mid"}, {"side", "child"}, {"bystander", "leaf"}} {
		f.store(t, mrMSP, c[0], "1.0.0", publishCallStep(c[1]))
		f.publish(t, mrMSP, c[0], "1.0.0")
		setWorkflowPerms(t, f.cs, mrMSP, storedWorkflow(t, f.cs, mrMSP, c[0], "1.0.0"), permWfExecute)
	}
	return f
}

func (f *stoppedCallersFixture) publishNewerLeaf(t *testing.T) {
	t.Helper()
	f.store(t, mrMSP, "leaf", "1.1.0", versionStep("1.1.0"))
	f.publish(t, mrMSP, "leaf", "1.1.0")
}

// pinnedTrigger stores a trigger of tenantID that pins name@version with status.
func (f *stoppedCallersFixture) pinnedTrigger(t *testing.T, tenantID, id, name, version string, status trigger.TriggerStatus) {
	t.Helper()
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, tenantID)
	require.NoError(t, f.triggers.CreateTrigger(ctx, &trigger.Trigger{ID: id, Name: id, TenantID: tenantID,
		Type: trigger.TriggerTypeManual, WorkflowName: name, WorkflowVersion: version, Status: status}))
}

// erroredTrigger stores a trigger that pins name@version and whose schedule names a date that
// never comes, as an earlier release could: a node loads it in error.
func (f *stoppedCallersFixture) erroredTrigger(t *testing.T, tenantID, id, name, version string) {
	t.Helper()
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, tenantID)
	require.NoError(t, f.triggers.CreateTrigger(ctx, &trigger.Trigger{ID: id, Name: id, Type: trigger.TriggerTypeSchedule,
		WorkflowName: name, WorkflowVersion: version, Schedule: &trigger.ScheduleConfig{CronExpression: "0 2 * * *", Enabled: true}}))
	record, err := f.stored.GetTrigger(ctx, id)
	require.NoError(t, err)
	record.ConfigPayload = bytes.Replace(record.ConfigPayload, []byte("0 2 * * *"), []byte("0 0 31 2 *"), 1)
	record.UpdatedAt = record.UpdatedAt.Add(time.Second)
	require.NoError(t, f.stored.StoreTrigger(ctx, record))
	got, err := f.triggers.GetTrigger(ctx, id)
	require.NoError(t, err)
	require.Equal(t, trigger.TriggerStatusError, got.Status)
}

func (f *stoppedCallersFixture) beginChild(t *testing.T) (WorkflowPublishBeginResponse, func()) {
	t.Helper()
	return ceremonyBegin(t, f.srv, f.publisher(t, mrMSP), mrMSP, "child", "1.0.0")
}

// runStatus is the status a person's manual run of name is answered with.
func (f *stoppedCallersFixture) runStatus(t *testing.T, name string) int {
	t.Helper()
	return f.do(t, http.MethodPost, "/workflows/"+name+"/execute", shareClient("tech", mrMSP), []byte("{}")).Code
}

func TestWorkflowPublish_BeginNamesTheCallersThePublishStops(t *testing.T) {
	t.Parallel()
	f := newStoppedCallersFixture(t)
	f.pinnedTrigger(t, mrMSP, "on-mid", "mid", "1.0.0", trigger.TriggerStatusActive)
	f.pinnedTrigger(t, mrMSP, "on-side", "side", "1.0.0", trigger.TriggerStatusInactive)
	f.pinnedTrigger(t, mrMSP, "on-top-other", "top", "2.0.0", trigger.TriggerStatusActive)
	f.pinnedTrigger(t, testRootTenantID, "elsewhere", "top", "1.0.0", trigger.TriggerStatusActive)

	unchanged, _ := f.beginChild(t)
	assert.Equal(t, []workflow.StoppedCaller{}, unchanged.StoppedCallers, "the same bindings stop nothing")

	f.publishNewerLeaf(t)
	named := []string{"mid", "side", "top"}
	stillStart := []string{"bystander", "leaf", "child"}
	for _, name := range append(named, stillStart...) {
		require.Less(t, f.runStatus(t, name), http.StatusMultipleChoices, "%s starts before the publish", name)
	}

	begin, finish := f.beginChild(t)
	assert.Equal(t, []workflow.StoppedCaller{
		{Name: "mid", Version: "1.0.0", EnabledTrigger: true},
		{Name: "side", Version: "1.0.0"},
		{Name: "top", Version: "1.0.0"},
	}, begin.StoppedCallers)
	assert.False(t, begin.StoppedCallersUnavailable)

	finish()
	for _, name := range named {
		assert.Equal(t, http.StatusConflict, f.runStatus(t, name), "%s was named: it no longer starts", name)
	}
	for _, name := range stillStart {
		assert.Less(t, f.runStatus(t, name), http.StatusMultipleChoices, "%s was not named: it still starts", name)
	}
}

// A trigger in error on this node counts as enabled, and a pin counts however it spells
// the version.
func TestWorkflowPublish_StoppedCallerWithAnErroredOrRespelledPinIsMarked(t *testing.T) {
	f := newStoppedCallersFixture(t)
	f.erroredTrigger(t, mrMSP, "on-mid", "mid", "1.0.0")
	f.pinnedTrigger(t, mrMSP, "on-side", "side", "1.00.0", trigger.TriggerStatusActive)
	f.publishNewerLeaf(t)

	begin, _ := f.beginChild(t)
	assert.Equal(t, []workflow.StoppedCaller{
		{Name: "mid", Version: "1.0.0", EnabledTrigger: true},
		{Name: "side", Version: "1.0.0", EnabledTrigger: true},
		{Name: "top", Version: "1.0.0"},
	}, begin.StoppedCallers)
}

// Publishing the named callers again in the named order leaves each of them able to
// start: a caller binds the highest published version of each name, so every stopped
// version of a name is published before any caller of that name.
func TestWorkflowPublish_PublishingTheNamedCallersInOrderRestoresThem(t *testing.T) {
	t.Parallel()
	f := newStoppedCallersFixture(t)
	f.store(t, mrMSP, "z-mid", "1.0.0", publishCallStep("child"))
	f.publish(t, mrMSP, "z-mid", "1.0.0")
	f.store(t, mrMSP, "a-top", "1.0.0", publishCallStep("z-mid"))
	f.publish(t, mrMSP, "a-top", "1.0.0")
	f.store(t, mrMSP, "z-mid", "2.0.0", publishCallStep("child"))
	f.publish(t, mrMSP, "z-mid", "2.0.0")
	f.publishNewerLeaf(t)

	begin, finish := f.beginChild(t)
	finish()
	require.Contains(t, begin.StoppedCallers, workflow.StoppedCaller{Name: "z-mid", Version: "2.0.0"})
	require.Contains(t, begin.StoppedCallers, workflow.StoppedCaller{Name: "a-top", Version: "1.0.0"})
	for _, c := range begin.StoppedCallers {
		f.publish(t, mrMSP, c.Name, c.Version)
	}

	lookup := workflow.WorkflowBindingLookup{ConfigStore: f.cs, Verify: f.srv.VerifyWorkflowPublication}
	for _, c := range begin.StoppedCallers {
		state := workflow.PublicationStateOf(context.Background(), mrMSP,
			storedWorkflow(t, f.cs, mrMSP, c.Name, c.Version), lookup)
		assert.Equal(t, &workflow.PublicationState{Verifies: true}, state, "%s %s passes the start check", c.Name, c.Version)
	}
}

// Out of time, the answer names nobody and says it could not check.
func TestWorkflowPublish_StoppedCallersOutOfTimeAreUnavailable(t *testing.T) {
	t.Parallel()
	f := newStoppedCallersFixture(t)
	f.publishNewerLeaf(t)
	child := storedWorkflow(t, f.cs, mrMSP, "child", "1.0.0")
	bindings, err := workflow.ResolveWorkflowBindings(context.Background(), mrMSP, child,
		workflow.WorkflowBindingLookup{ConfigStore: f.cs, Verify: f.srv.VerifyWorkflowPublication})
	require.NoError(t, err)

	stopped, unavailable := f.srv.publishStoppedCallers(context.Background(), mrMSP, child, bindings)
	require.Len(t, stopped, 3)
	require.False(t, unavailable)

	expired, cancel := context.WithCancel(context.Background())
	cancel()
	stopped, unavailable = f.srv.publishStoppedCallers(expired, mrMSP, child, bindings)
	assert.Equal(t, []workflow.StoppedCaller{}, stopped)
	assert.True(t, unavailable)

	// Nothing computed past the deadline is reported as checked, an empty list included.
	_, unavailable = f.srv.publishStoppedCallers(expired, mrMSP, child, child.Publication.WorkflowBindings)
	assert.True(t, unavailable)
}

// stalledListStore is a config store whose listing does not return, whatever its
// context says, until release is closed.
type stalledListStore struct {
	cfgconfig.ConfigStore
	listing chan context.Context
	release chan struct{}
}

func (s *stalledListStore) ListConfigs(ctx context.Context, filter *cfgconfig.ConfigFilter) ([]*cfgconfig.ConfigEntry, error) {
	s.listing <- ctx
	<-s.release
	return s.ConfigStore.ListConfigs(ctx, filter)
}

// A store that ignores the deadline does not hold the answer: it comes when the time is
// up, while the store is still listing.
func TestWorkflowPublish_AStalledStoreDoesNotHoldTheAnswer(t *testing.T) {
	t.Parallel()
	f := newStoppedCallersFixture(t)
	f.publishNewerLeaf(t)
	child := storedWorkflow(t, f.cs, mrMSP, "child", "1.0.0")
	stalled := &stalledListStore{ConfigStore: f.cs, listing: make(chan context.Context, 1), release: make(chan struct{})}
	defer close(stalled.release)
	f.handler.configStore = stalled

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type answer struct {
		stopped     []workflow.StoppedCaller
		unavailable bool
	}
	answered := make(chan answer, 1)
	called := time.Now()
	go func() {
		stopped, unavailable := f.srv.publishStoppedCallers(ctx, mrMSP, child, nil)
		answered <- answer{stopped, unavailable}
	}()
	listing := <-stalled.listing
	deadline, bounded := listing.Deadline()
	require.True(t, bounded, "the time is bounded for a caller with no deadline of its own")
	assert.LessOrEqual(t, deadline.Sub(called), publishStoppedCallersTimeout+time.Second)

	cancel()
	select {
	case got := <-answered:
		assert.Equal(t, answer{[]workflow.StoppedCaller{}, true}, got)
	case <-time.After(30 * time.Second):
		t.Fatal("the answer waits for the stalled store")
	}
}

// failingTriggerListStore is a trigger store whose listing fails while fail is set.
type failingTriggerListStore struct {
	business.TriggerStore
	fail atomic.Bool
}

func (s *failingTriggerListStore) ListTriggers(ctx context.Context, filter business.TriggerStoreFilter) ([]*business.TriggerRecord, error) {
	if s.fail.Load() {
		return nil, errors.New("listing unavailable")
	}
	return s.TriggerStore.ListTriggers(ctx, filter)
}

// When the trigger store cannot be read, begin says so; it never marks the callers from
// this node's copy, which another node's change may have outdated.
func TestWorkflowPublish_BeginSaysWhenTheTriggerStoreCannotBeRead(t *testing.T) {
	t.Parallel()
	f := newStoppedCallersFixture(t)
	store := &failingTriggerListStore{TriggerStore: pkgtesting.SetupTestStorage(t).GetTriggerStore()}
	f.triggers.SetPersistence(store, f.srv.secretStore)
	f.pinnedTrigger(t, mrMSP, "on-mid", "mid", "1.0.0", trigger.TriggerStatusActive)
	f.publishNewerLeaf(t)

	store.fail.Store(true)
	begin, _ := f.beginChild(t)
	assert.True(t, begin.StoppedCallersUnavailable)
	assert.Equal(t, []workflow.StoppedCaller{
		{Name: "mid", Version: "1.0.0"}, {Name: "side", Version: "1.0.0"}, {Name: "top", Version: "1.0.0"},
	}, begin.StoppedCallers)

	store.fail.Store(false)
	begin, _ = f.beginChild(t)
	assert.False(t, begin.StoppedCallersUnavailable)
	assert.True(t, begin.StoppedCallers[0].EnabledTrigger)
}

// The publish goes on when the triggers cannot be read, and begin says so.
func TestWorkflowPublish_BeginSucceedsWhenTheTriggersCannotBeListed(t *testing.T) {
	t.Parallel()
	f := newStoppedCallersFixture(t)
	f.publishNewerLeaf(t)
	f.handler.triggerManager = nil

	begin, finish := f.beginChild(t)
	assert.True(t, begin.StoppedCallersUnavailable)
	require.Len(t, begin.StoppedCallers, 3, "the callers themselves are still named")
	finish()
}
