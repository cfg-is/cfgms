// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package dispatcher

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	configsignature "github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/run"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// lockNode is one controller node: its own queue handle, run manager, dispatcher
// and control plane over stores it shares with the other nodes.
type lockNode struct {
	queue   *script.ExecutionQueue
	manager *run.Manager
	d       *Dispatcher
	cp      *testControlPlane
	// holdsSession says whether the stewards are connected to this node.
	holdsSession bool
}

// lockStores are the queue and run stores the nodes of a test share. The same
// behaviour over a cluster's PostgreSQL stores is tested in
// features/controller/run (TestDeviceLock_FreedByAnotherNode).
type lockStores struct {
	queue script.QueueStore
	runs  run.RunStore
}

func newLockStores(t *testing.T) lockStores {
	t.Helper()
	db := mustOpenMemDB(t)
	db.SetMaxOpenConns(1) // an in-memory sqlite database is per connection
	runs := run.NewRunStoreSQL(db)
	require.NoError(t, runs.Init(context.Background()))
	return lockStores{queue: script.NewInMemoryQueueStore(), runs: runs}
}

// newLockNode builds a node connected as the controller's start-up code connects
// it. Its poll loop is not started: a test calls tick for one poll.
func newLockNode(t *testing.T, stores lockStores, holdsSession bool, poll time.Duration) *lockNode {
	t.Helper()
	n := &lockNode{cp: &testControlPlane{}, holdsSession: holdsSession}
	n.queue = script.NewExecutionQueue(script.NewExecutionMonitor(), time.Hour, stores.queue, nil, time.Hour)
	t.Cleanup(n.queue.Stop)
	n.manager = run.NewManager(stores.runs, n.queue)
	d, err := New(&Config{
		Queue: n.queue, ControlPlane: n.cp, PollInterval: poll, Logger: logging.NewNoopLogger(),
		IsLocallyConnected: func(string) bool { return n.holdsSession },
	})
	require.NoError(t, err)
	n.d = d
	d.SetRunCompletionSink(n.manager)
	n.manager.SetDeviceLockReleaser(d)
	return n
}

// tick runs one poll of the dispatcher and waits for the dispatches it started.
func (n *lockNode) tick() {
	n.d.poll(context.Background())
	n.d.wg.Wait()
}

// command queues an inline command for device on this node and returns its run and
// execution IDs. Its lock lives ten minutes, far longer than any wait in a test.
func (n *lockNode) command(t *testing.T, device, text string) (runID, executionID string) {
	t.Helper()
	runID, err := run.SynthesizeCommandRunForDevices(context.Background(), n.manager, n.queue,
		[]fleet.StewardResult{{ID: device, TenantID: "tenant-a"}}, "tenant-a", "admin", fleet.Filter{},
		text, script.ShellBash, nil, nil, nil, nil, "", time.Time{}, 5*time.Minute)
	require.NoError(t, err)
	return runID, n.onlyExecution(t, runID)
}

// action queues a steward action for device on this node and returns its run ID.
func (n *lockNode) action(t *testing.T, device string) string {
	t.Helper()
	runID, err := run.SynthesizeActionRunForDevices(context.Background(), n.manager, n.queue,
		[]fleet.StewardResult{{ID: device, TenantID: "tenant-a"}}, "tenant-a", "admin", fleet.Filter{},
		script.StewardActionSpec{Verb: "service.restart", TargetKind: "service", TargetName: "spooler"},
		&run.CommandSignature{Algorithm: "ecdsa-sha256", Value: "v", PublicKey: "k"},
		[]string{device}, "nonce-"+device, time.Now().Add(time.Minute))
	require.NoError(t, err)
	return runID
}

func (n *lockNode) onlyExecution(t *testing.T, runID string) string {
	t.Helper()
	jobs, err := n.manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	return jobs[0].ExecutionID
}

// sentTo lists the execution IDs of the commands this node sent to device.
func (n *lockNode) sentTo(device string) []string {
	n.cp.mu.Lock()
	defer n.cp.mu.Unlock()
	var ids []string
	for _, cmd := range n.cp.sent {
		if cmd.Command.StewardID == device {
			id, _ := cmd.Command.Params["execution_id"].(string)
			ids = append(ids, id)
		}
	}
	return ids
}

// holder returns the execution that holds device's slot on this node.
func (n *lockNode) holder(device string) string {
	n.d.lockMetaMu.Lock()
	defer n.d.lockMetaMu.Unlock()
	return n.d.lockMetaMap[device].executionID
}

// A cancel served by the node without the steward's session frees the device on the
// node that holds it: that node's next poll sends the next queued command.
func TestCancelOnOtherNode_FreesDevice(t *testing.T) {
	t.Run("one poll after the cancel", func(t *testing.T) {
		const device = "steward-cancel"
		stores := newLockStores(t)
		holder := newLockNode(t, stores, true, 24*time.Hour)
		other := newLockNode(t, stores, false, 24*time.Hour)

		firstRun, first := other.command(t, device, "echo first")
		holder.tick()
		require.Equal(t, []string{first}, holder.sentTo(device))
		_, second := other.command(t, device, "echo second")
		holder.tick()
		require.Equal(t, []string{first}, holder.sentTo(device), "the device is busy")

		require.NoError(t, other.manager.CancelRun(context.Background(), firstRun))
		other.tick()
		holder.tick()

		assert.Equal(t, []string{first, second}, holder.sentTo(device), "one poll after the cancel sends the next command")
		assert.Equal(t, second, holder.holder(device))
		assert.Empty(t, other.sentTo(device), "only the node with the session sends")
	})
	t.Run("through the running poll loop", func(t *testing.T) {
		const device = "steward-loop"
		stores := newLockStores(t)
		holder := newLockNode(t, stores, true, 20*time.Millisecond)
		other := newLockNode(t, stores, false, 24*time.Hour)
		require.NoError(t, holder.d.Start(context.Background()))
		t.Cleanup(holder.d.Stop)

		firstRun, first := other.command(t, device, "echo first")
		require.Eventually(t, func() bool { return len(holder.sentTo(device)) == 1 }, 10*time.Second, 5*time.Millisecond)
		_, second := other.command(t, device, "echo second")
		require.NoError(t, other.manager.CancelRun(context.Background(), firstRun))
		require.Eventually(t, func() bool { return len(holder.sentTo(device)) == 2 }, 10*time.Second, 5*time.Millisecond)
		assert.Equal(t, []string{first, second}, holder.sentTo(device))
	})
}

// A cancel of an execution that no longer holds the device's slot leaves the slot to
// the newer execution that does, whichever node serves the cancel.
func TestCancelOfOlderExecution_KeepsNewerLock(t *testing.T) {
	test := func(t *testing.T, twoNodes bool) {
		const device = "steward-older"
		stores := newLockStores(t)
		holder := newLockNode(t, stores, true, 24*time.Hour)
		canceller := holder
		if twoNodes {
			canceller = newLockNode(t, stores, false, 24*time.Hour)
		}

		// The older execution ended in the queue, its result was never stored on its
		// job: its run is still open and can be cancelled.
		olderRun, older := holder.command(t, device, "echo older")
		holder.tick()
		require.Equal(t, older, holder.holder(device))
		require.NoError(t, holder.queue.AcknowledgeCompletion(older, device, script.QueueStateCompleted, nil))
		_, newer := holder.command(t, device, "echo newer")
		holder.tick()
		require.Equal(t, newer, holder.holder(device))
		_, waiting := holder.command(t, device, "echo waiting")

		require.NoError(t, canceller.manager.CancelRun(context.Background(), olderRun))
		canceller.tick()
		holder.tick()

		assert.Equal(t, newer, holder.holder(device), "the newer execution keeps its lock")
		assert.Equal(t, []string{older, newer}, holder.sentTo(device), "nothing is sent while it runs")
		state, err := holder.queue.ActiveEntryState(device, waiting)
		require.NoError(t, err)
		assert.Equal(t, script.QueueStateQueued, state)
	}
	t.Run("one node", func(t *testing.T) { test(t, false) })
	t.Run("two nodes", func(t *testing.T) { test(t, true) })
}

// A job the expiry sweep closed frees the device, also when the node that wins the
// sweep is not the one that holds the lock.
func TestExpiredJob_FreesDevice(t *testing.T) {
	test := func(t *testing.T, twoNodes bool) {
		const device = "steward-expired"
		ctx := context.Background()
		stores := newLockStores(t)
		holder := newLockNode(t, stores, true, 24*time.Hour)
		winner := holder
		if twoNodes {
			winner = newLockNode(t, stores, false, 24*time.Hour)
		}

		runID := holder.action(t, device)
		action := holder.onlyExecution(t, runID)
		holder.tick()
		require.Equal(t, []string{action}, holder.sentTo(device))
		_, next := holder.command(t, device, "echo next")

		// The steward never reports. The winner's sweep runs after the action's
		// timeout; the lock itself is seconds old.
		winner.d.sweepActionJobsAt(ctx, time.Now().UTC().Add(script.StewardActionTimeout+time.Second))
		jobs, err := holder.manager.ListRunJobs(ctx, runID)
		require.NoError(t, err)
		require.Equal(t, run.ResultCodeNoResult, jobs[0].ResultCode)
		holder.tick()

		assert.Equal(t, []string{action, next}, holder.sentTo(device))
		assert.Equal(t, next, holder.holder(device))
	}
	t.Run("the holder wins the sweep", func(t *testing.T) { test(t, false) })
	t.Run("the other node wins the sweep", func(t *testing.T) { test(t, true) })
}

// A steward that moves to another node while its command runs reports the result
// there. The node that sent the command frees the device on its next poll, without a
// cancel, so the device does not wait for that lock when it comes back.
func TestResultOnOtherNode_FreesDevice(t *testing.T) {
	const device = "steward-moved"
	stores := newLockStores(t)
	sender := newLockNode(t, stores, true, 24*time.Hour)
	other := newLockNode(t, stores, false, 24*time.Hour)

	firstRun, first := sender.command(t, device, "echo first")
	sender.tick()
	require.Equal(t, []string{first}, sender.sentTo(device))

	sender.holdsSession, other.holdsSession = false, true
	require.NoError(t, other.d.handleCompletionEvent(context.Background(), &controlplaneTypes.Event{
		ID: "evt-" + first, Type: controlplaneTypes.EventScriptCompleted, StewardID: device, Timestamp: time.Now(),
		Details: map[string]interface{}{"execution_id": first, "exit_code": float64(0)},
	}))
	other.d.wg.Wait()
	r, err := sender.manager.GetRun(context.Background(), firstRun)
	require.NoError(t, err)
	require.Equal(t, run.RunStatusCompleted, r.Status)
	require.Equal(t, first, sender.holder(device), "the sender has not polled yet")

	sender.holdsSession, other.holdsSession = true, false
	_, second := sender.command(t, device, "echo second")
	sender.tick()

	assert.Equal(t, []string{first, second}, sender.sentTo(device))
	assert.Equal(t, second, sender.holder(device))
}

// unreadableEntryStore is a queue store whose single-entry read fails while
// failing is set, as when the shared database cannot be reached.
type unreadableEntryStore struct {
	script.QueueStore
	failing bool
}

func (s *unreadableEntryStore) Get(executionID string) (*script.QueueEntry, error) {
	if s.failing {
		return nil, errors.New("queue store unavailable")
	}
	return s.QueueStore.Get(executionID)
}

// A lock is kept while the queue cannot be read, and while its dispatch has not
// named its execution yet.
func TestPoll_KeepsLockItCannotJudge(t *testing.T) {
	stores := newLockStores(t)
	unreadable := &unreadableEntryStore{QueueStore: stores.queue}
	n := newLockNode(t, lockStores{queue: unreadable, runs: stores.runs}, true, 24*time.Hour)

	runID, first := n.command(t, "device-read", "echo first")
	n.tick()
	require.NoError(t, n.queue.CancelExecution("device-read", first))
	unreadable.failing = true
	n.tick()
	assert.Equal(t, first, n.holder("device-read"), "a failed read keeps the lock")
	unreadable.failing = false
	n.tick()
	assert.Empty(t, n.holder("device-read"))
	require.NoError(t, n.manager.CancelRun(context.Background(), runID))

	require.True(t, n.d.tryAcquireDevice("device-new"))
	n.tick()
	assert.False(t, n.d.tryAcquireDevice("device-new"), "a slot without an execution is left as it is")
}

// refusingControlPlane runs onSend and then refuses the command.
type refusingControlPlane struct {
	*testControlPlane
	onSend func()
	err    error
}

func (p *refusingControlPlane) SendCommand(context.Context, *controlplaneTypes.SignedCommand) error {
	p.onSend()
	return p.err
}

// A dispatch that fails after its run was cancelled does not free the slot that a
// newer execution took in the meantime.
func TestFailedDispatchOfCancelledRun_KeepsNewerLock(t *testing.T) {
	for name, sendErr := range map[string]error{
		"locked down":        controlplaneInterfaces.ErrStewardLockedDown,
		"status unavailable": controlplaneInterfaces.ErrStewardStatusUnavailable,
	} {
		t.Run(name, func(t *testing.T) {
			const device = "device-1"
			n := newLockNode(t, newLockStores(t), true, 24*time.Hour)
			runID, _ := n.command(t, device, "echo older")
			n.d.controlPlane = &refusingControlPlane{testControlPlane: n.cp, err: sendErr, onSend: func() {
				assert.NoError(t, n.manager.CancelRun(context.Background(), runID))
				assert.True(t, n.d.tryAcquireDevice(device), "the cancel freed the slot")
				n.d.setLockExecution(device, "exec-newer", time.Minute)
			}}

			n.d.dispatchForDevice(context.Background(), device)

			assert.Equal(t, "exec-newer", n.holder(device))
			assert.False(t, n.d.tryAcquireDevice(device), "the newer execution still holds the slot")
		})
	}
}

// hookedSigner runs onSign while a command is being signed, the last step before the
// dispatch checks that it still holds the slot.
type hookedSigner struct {
	testCommandSigner
	onSign func()
}

func (s hookedSigner) Sign(data []byte) (*configsignature.ConfigSignature, error) {
	s.onSign()
	return s.testCommandSigner.Sign(data)
}

// A command whose run is cancelled while it is prepared is not sent: the cancel
// freed the slot, and the next command may already be in flight.
func TestCancelWhilePreparing_CommandIsNotSent(t *testing.T) {
	const device = "device-1"
	kinds := map[string]func(t *testing.T, n *lockNode) string{
		"script": func(t *testing.T, n *lockNode) string {
			runID, _ := n.command(t, device, "echo older")
			return runID
		},
		"steward action": func(t *testing.T, n *lockNode) string { return n.action(t, device) },
	}
	for name, queueOlder := range kinds {
		t.Run(name, func(t *testing.T) {
			n := newLockNode(t, newLockStores(t), true, 24*time.Hour)
			runID := queueOlder(t, n)
			n.d.signer = hookedSigner{onSign: func() {
				assert.NoError(t, n.manager.CancelRun(context.Background(), runID))
				assert.True(t, n.d.tryAcquireDevice(device), "the cancel freed the slot")
				n.d.setLockExecution(device, "exec-newer", time.Minute)
			}}

			n.d.dispatchForDevice(context.Background(), device)

			assert.Empty(t, n.sentTo(device))
			assert.Equal(t, "exec-newer", n.holder(device))
			jobs, err := n.manager.ListRunJobs(context.Background(), runID)
			require.NoError(t, err)
			require.Len(t, jobs, 1)
			assert.Equal(t, run.JobStatusCancelled, jobs[0].Status)
		})
	}
}

// A release deletes the slot's metadata before it empties the slot. In the other
// order it could delete the metadata of the dispatch that takes the slot next, and a
// slot without metadata is never freed again.
func TestReleaseDevice_DeletesMetadataBeforeTheSlotIsFree(t *testing.T) {
	const device = "device-1"
	n := newLockNode(t, newLockStores(t), true, 24*time.Hour)
	require.True(t, n.d.tryAcquireDevice(device))
	slot := n.d.lockForDevice(device)

	n.d.lockMetaMu.Lock() // the release cannot delete the metadata yet
	released := make(chan struct{})
	go func() {
		defer close(released)
		n.d.releaseDevice(device)
	}()
	assert.Never(t, func() bool { return len(slot) == 0 }, 200*time.Millisecond, 5*time.Millisecond,
		"the slot is still taken while its metadata exists")
	n.d.lockMetaMu.Unlock()

	<-released
	assert.Empty(t, slot)
	assert.Empty(t, n.d.lockMetaMap)
}
