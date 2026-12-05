// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package batchjob_test

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/batchjob"
	"github.com/cfgis/cfgms/features/controller/commands"
	cpinterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// ----------------------------------------------------------------------------
// Test control plane — real ControlPlaneProvider implementation, no mocks.
// ----------------------------------------------------------------------------

var _ cpinterfaces.ControlPlaneProvider = (*executorTestCP)(nil)

// executorTestCP records sent commands and allows tests to inject completion events.
type executorTestCP struct {
	mu           sync.Mutex
	sent         []*controlplaneTypes.SignedCommand
	sentByID     map[string]*controlplaneTypes.SignedCommand
	eventHandler cpinterfaces.EventHandler
	refuse       map[string]error // steward ID -> error SendCommand returns (e.g. the lockdown refusal)
	// refuseRollback is like refuse but applies only to commands carrying a config_ref param.
	refuseRollback map[string]error
	// onSend, when set, runs for every command SendCommand receives, without p.mu held.
	onSend func(cmd *controlplaneTypes.SignedCommand)
}

func newExecutorTestCP() *executorTestCP {
	return &executorTestCP{sentByID: make(map[string]*controlplaneTypes.SignedCommand)}
}

func (p *executorTestCP) Name() string      { return "executor-test" }
func (p *executorTestCP) IsConnected() bool { return true }
func (p *executorTestCP) Initialize(_ context.Context, _ map[string]interface{}) error {
	return nil
}
func (p *executorTestCP) Start(_ context.Context) error     { return nil }
func (p *executorTestCP) Stop(_ context.Context) error      { return nil }
func (p *executorTestCP) Reconnect(_ context.Context) error { return nil }
func (p *executorTestCP) FanOutCommand(_ context.Context, cmd *controlplaneTypes.SignedCommand, ids []string) (*controlplaneTypes.FanOutResult, error) {
	return &controlplaneTypes.FanOutResult{Succeeded: ids, Failed: map[string]error{}}, nil
}
func (p *executorTestCP) SubscribeCommands(_ context.Context, _ string, _ cpinterfaces.CommandHandler) error {
	return nil
}
func (p *executorTestCP) PublishEvent(_ context.Context, _ *controlplaneTypes.Event) error {
	return nil
}
func (p *executorTestCP) SendHeartbeat(_ context.Context, _ *controlplaneTypes.Heartbeat) error {
	return nil
}
func (p *executorTestCP) SubscribeHeartbeats(_ context.Context, _ cpinterfaces.HeartbeatHandler) error {
	return nil
}
func (p *executorTestCP) GetStats(_ context.Context) (*controlplaneTypes.ControlPlaneStats, error) {
	return &controlplaneTypes.ControlPlaneStats{}, nil
}
func (p *executorTestCP) SendCommand(_ context.Context, cmd *controlplaneTypes.SignedCommand) error {
	p.mu.Lock()
	hook := p.onSend
	p.mu.Unlock()
	if hook != nil {
		hook(cmd)
	}
	p.mu.Lock()
	if err := p.refuse[cmd.Command.StewardID]; err != nil {
		p.mu.Unlock()
		return err
	}
	if _, isRollback := cmd.Command.Params["config_ref"]; isRollback {
		if err := p.refuseRollback[cmd.Command.StewardID]; err != nil {
			p.mu.Unlock()
			return err
		}
	}
	p.sent = append(p.sent, cmd)
	p.sentByID[cmd.Command.ID] = cmd
	p.mu.Unlock()
	return nil
}
func (p *executorTestCP) SubscribeEvents(_ context.Context, _ *controlplaneTypes.EventFilter, handler cpinterfaces.EventHandler) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.eventHandler = handler
	return nil
}

func (p *executorTestCP) injectEvent(ctx context.Context, cmd *controlplaneTypes.SignedCommand, eventType controlplaneTypes.EventType) error {
	p.mu.Lock()
	h := p.eventHandler
	p.mu.Unlock()
	if h == nil {
		return nil
	}
	return h(ctx, &controlplaneTypes.Event{
		ID:        string(eventType) + "-" + cmd.Command.ID,
		Type:      eventType,
		StewardID: cmd.Command.StewardID,
		CommandID: cmd.Command.ID,
		Timestamp: time.Now(),
	})
}

func (p *executorTestCP) injectCommandReceived(ctx context.Context, cmd *controlplaneTypes.SignedCommand) error {
	return p.injectEvent(ctx, cmd, controlplaneTypes.EventCommandReceived)
}

func (p *executorTestCP) injectCommandCompleted(ctx context.Context, cmd *controlplaneTypes.SignedCommand) error {
	return p.injectEvent(ctx, cmd, controlplaneTypes.EventCommandCompleted)
}

func (p *executorTestCP) injectCommandFailed(ctx context.Context, cmd *controlplaneTypes.SignedCommand) error {
	return p.injectEvent(ctx, cmd, controlplaneTypes.EventCommandFailed)
}

func (p *executorTestCP) getByID(cmdID string) *controlplaneTypes.SignedCommand {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sentByID[cmdID]
}

func (p *executorTestCP) sentCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.sent)
}

// sentWithParam returns sent commands that have the given string param key=value.
func (p *executorTestCP) sentWithParam(key, value string) []*controlplaneTypes.SignedCommand {
	p.mu.Lock()
	defer p.mu.Unlock()
	var result []*controlplaneTypes.SignedCommand
	for _, cmd := range p.sent {
		if v, ok := cmd.Command.Params[key]; ok {
			if sv, ok2 := v.(string); ok2 && sv == value {
				result = append(result, cmd)
			}
		}
	}
	return result
}

// ----------------------------------------------------------------------------
// Fleet adapter — bridges fleet.FleetQuery to batchjob.FleetQuery.
// The import from fleet is only in this test file; executor.go avoids it to
// prevent the cycle: batchjob → fleet → business → batchjob.
// ----------------------------------------------------------------------------

// recordingFleetQuery is a real FleetQuery that serves metadata from a fixed
// fleet and records every Lookup call. It deliberately holds more stewards
// than any job targets, so a lookup that is wider than requested is visible.
type recordingFleetQuery struct {
	mu     sync.Mutex
	fleet  []batchjob.StewardMeta
	lookup [][]string
	// err, when set, is returned by every Lookup call (fleet source unavailable).
	err error
}

func (q *recordingFleetQuery) Lookup(_ context.Context, ids []string) ([]batchjob.StewardMeta, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.lookup = append(q.lookup, append([]string(nil), ids...))
	if q.err != nil {
		return nil, q.err
	}
	// Intentionally returns the whole fleet: the executor must not trust it
	// to choose recipients.
	return append([]batchjob.StewardMeta(nil), q.fleet...), nil
}

func (q *recordingFleetQuery) calls() [][]string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return append([][]string(nil), q.lookup...)
}

func newTestFleetQuery(ids ...string) *recordingFleetQuery {
	q := &recordingFleetQuery{}
	for _, id := range ids {
		q.fleet = append(q.fleet, batchjob.StewardMeta{ID: id})
	}
	return q
}

// ----------------------------------------------------------------------------
// Completion driver — polls publisher pending commands and injects events.
// Using GetPendingCommands() instead of a cmdCh avoids the race where the
// event is injected before PublishCommandWithCallback registers the pending entry.
// ----------------------------------------------------------------------------

// completionDriver polls a Publisher for pending commands and, for each one,
// injects the events a steward sends: command_received, then the terminal
// event. shouldFail(stewardID) controls whether each steward succeeds or fails.
type completionDriver struct {
	t          testing.TB
	cp         *executorTestCP
	publisher  *commands.Publisher
	shouldFail func(stewardID string) bool
	cancel     context.CancelFunc
	done       chan struct{}
}

func newCompletionDriver(t testing.TB, cp *executorTestCP, pub *commands.Publisher, shouldFail func(string) bool) *completionDriver {
	t.Helper()
	return &completionDriver{
		t:          t,
		cp:         cp,
		publisher:  pub,
		shouldFail: shouldFail,
		done:       make(chan struct{}),
	}
}

// start begins the polling loop in a goroutine. Call stop() when done.
func (d *completionDriver) start(parentCtx context.Context) {
	ctx, cancel := context.WithCancel(parentCtx)
	d.cancel = cancel
	go func() {
		defer close(d.done)
		defer cancel()
		completed := make(map[string]bool)
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Millisecond):
			}
			for _, cmdID := range d.publisher.GetPendingCommands() {
				if completed[cmdID] {
					continue
				}
				cmd := d.cp.getByID(cmdID)
				if cmd == nil {
					continue
				}
				completed[cmdID] = true
				inject := d.cp.injectCommandCompleted
				if d.shouldFail(cmd.Command.StewardID) {
					inject = d.cp.injectCommandFailed
				}
				injectErr := d.cp.injectCommandReceived(ctx, cmd)
				if injectErr == nil {
					injectErr = inject(ctx, cmd)
				}
				if injectErr != nil {
					d.t.Logf("completionDriver: inject event for %s: %v", cmdID, injectErr)
				}
			}
		}
	}()
}

func (d *completionDriver) stop() {
	d.cancel()
	<-d.done
}

// ----------------------------------------------------------------------------
// Shared test setup.
// ----------------------------------------------------------------------------

type executorFixture struct {
	cp        *executorTestCP
	store     business.BatchJobStore
	publisher *commands.Publisher
	executor  *batchjob.RollingBatchExecutor
	ids       []string
	ctx       context.Context
	cancel    context.CancelFunc
}

func newExecutorFixture(t *testing.T, stewardIDs ...string) *executorFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)

	cp := newExecutorTestCP()
	logger := logging.NewNoopLogger()

	pub, err := commands.New(&commands.Config{
		ControlPlane: cp,
		Logger:       logger,
	})
	require.NoError(t, err)
	require.NoError(t, pub.Start(ctx))

	store := newTestBatchJobStore()
	require.NoError(t, store.Initialize(ctx))

	exec := batchjob.NewRollingBatchExecutor(
		store,
		newTestFleetQuery(stewardIDs...),
		pub,
		nil, // no quorum checker
		logger,
	)

	return &executorFixture{
		cp:        cp,
		store:     store,
		publisher: pub,
		executor:  exec,
		ids:       stewardIDs,
		ctx:       ctx,
		cancel:    cancel,
	}
}

func (f *executorFixture) cleanup() { f.cancel() }

// driveAllSucceed starts a completion driver that succeeds all stewards.
func (f *executorFixture) driveAllSucceed(t testing.TB) *completionDriver {
	t.Helper()
	d := newCompletionDriver(t, f.cp, f.publisher, func(_ string) bool { return false })
	d.start(f.ctx)
	return d
}

// driveFirstFails starts a driver that fails the first unique steward it sees
// and succeeds the rest.
func (f *executorFixture) driveFirstFails(t testing.TB) *completionDriver {
	t.Helper()
	var mu sync.Mutex
	failedOne := false
	d := newCompletionDriver(t, f.cp, f.publisher, func(stewardID string) bool {
		mu.Lock()
		defer mu.Unlock()
		if !failedOne {
			failedOne = true
			return true
		}
		return false
	})
	d.start(f.ctx)
	return d
}

func newPendingJob(id string, batchSize int) *business.BatchJob {
	now := time.Now().UTC()
	return &business.BatchJob{
		ID:          id,
		TenantID:    "tenant-1",
		Selector:    "all",
		Config:      business.BatchJobConfig{BatchSize: batchSize},
		Status:      business.BatchJobStatusPending,
		CreatedAt:   now,
		UpdatedAt:   now,
		InitiatedBy: "test-operator",
	}
}

// ----------------------------------------------------------------------------
// Tests.
// ----------------------------------------------------------------------------

// TestRollingBatchExecutor_SequentialBatches is the REQUIRED test:
// 4 stewards, BatchSize=2 → batch 0 timestamps must precede batch 1 timestamps.
func TestRollingBatchExecutor_SequentialBatches(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2", "s-3")
	defer f.cleanup()

	job := newPendingJob("job-seq", 2)
	job.Targets = f.ids
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	d := f.driveAllSucceed(t)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))

	got, err := f.store.GetBatchJob(f.ctx, "job-seq")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
	require.Len(t, got.Steps, 2, "4 stewards / batch 2 = 2 steps")

	// [REQUIRED]: batch 0 timestamps precede batch 1 timestamps (no parallel dispatch).
	s0 := got.Steps[0]
	s1 := got.Steps[1]
	require.NotNil(t, s0.StartedAt, "step 0 must have StartedAt")
	require.NotNil(t, s0.CompletedAt, "step 0 must have CompletedAt")
	require.NotNil(t, s1.StartedAt, "step 1 must have StartedAt")

	assert.False(t, s0.StartedAt.After(*s1.StartedAt),
		"step 0 StartedAt must not be after step 1 StartedAt")
	assert.False(t, s0.CompletedAt.After(*s1.StartedAt),
		"step 0 CompletedAt must not be after step 1 StartedAt — batches must be sequential")

	// Exactly 4 commands must have been sent (2 per batch).
	assert.Equal(t, 4, f.cp.sentCount())
}

// TestRollingBatchExecutor_FailurePausesBatchZero is the REQUIRED test:
// injected failure on one steward in batch 0 → job paused, batch 1 never dispatched.
func TestRollingBatchExecutor_FailurePausesBatchZero(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2", "s-3")
	defer f.cleanup()

	job := newPendingJob("job-fail", 2)
	job.Targets = f.ids
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	d := f.driveFirstFails(t)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))

	got, err := f.store.GetBatchJob(f.ctx, "job-fail")
	require.NoError(t, err)

	// [REQUIRED]: job must be paused after batch 0 failure.
	assert.Equal(t, business.BatchJobStatusPaused, got.Status,
		"job must be paused when a steward in batch 0 fails")

	// [REQUIRED]: only 2 commands sent (batch 0 only), none to batch 1 stewards.
	assert.Equal(t, 2, f.cp.sentCount(),
		"no CommandSyncConfig must be sent to batch 1 stewards")

	// Step 0 must be failed with the failing steward recorded.
	require.Len(t, got.Steps, 1, "only step 0 should be persisted")
	assert.Equal(t, business.BatchStepStatusFailed, got.Steps[0].Status)
	assert.NotEmpty(t, got.Steps[0].FailedIDs, "failed IDs must be recorded")
}

// TestRollingBatchExecutor_ReceivedThenTerminal_OnlyFailedStewardFails sends
// each steward's events through the real publisher in the order a steward
// produces them. command_received must not decide the result: a steward that
// then completes is not failed, and one that then fails is the only failed ID.
func TestRollingBatchExecutor_ReceivedThenTerminal_OnlyFailedStewardFails(t *testing.T) {
	run := func(t *testing.T, jobID string, failing string) *business.BatchJob {
		t.Helper()
		f := newExecutorFixture(t, "s-0", "s-1", "s-2")
		defer f.cleanup()

		job := newPendingJob(jobID, 3)
		job.Targets = f.ids
		require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

		d := newCompletionDriver(t, f.cp, f.publisher, func(stewardID string) bool { return stewardID == failing })
		d.start(f.ctx)
		defer d.stop()

		require.NoError(t, f.executor.Execute(f.ctx, job))
		assert.Equal(t, 3, f.cp.sentCount())
		assert.Empty(t, f.publisher.GetPendingCommands())

		got, err := f.store.GetBatchJob(f.ctx, jobID)
		require.NoError(t, err)
		require.Len(t, got.Steps, 1)
		return got
	}

	t.Run("every steward completes", func(t *testing.T) {
		got := run(t, "job-received-completed", "")
		assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
		assert.Equal(t, business.BatchStepStatusCompleted, got.Steps[0].Status)
		assert.Empty(t, got.Steps[0].FailedIDs)
	})

	t.Run("one steward fails", func(t *testing.T) {
		got := run(t, "job-received-failed", "s-1")
		assert.Equal(t, business.BatchJobStatusPaused, got.Status)
		assert.Equal(t, business.BatchStepStatusFailed, got.Steps[0].Status)
		assert.Equal(t, []string{"s-1"}, got.Steps[0].FailedIDs)
	})
}

// TestRollingBatchExecutor_AllCompleted validates end-to-end completion
// with a single batch of 3 stewards.
func TestRollingBatchExecutor_AllCompleted(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2")
	defer f.cleanup()

	job := newPendingJob("job-all", 10) // batch size > steward count → single batch
	job.Targets = f.ids
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	d := f.driveAllSucceed(t)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))

	got, err := f.store.GetBatchJob(f.ctx, "job-all")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
	require.Len(t, got.Steps, 1)
	assert.Equal(t, business.BatchStepStatusCompleted, got.Steps[0].Status)
	assert.Len(t, got.Steps[0].StewardIDs, 3)
}

// sentStewards returns the sorted steward IDs that received a command.
func (p *executorTestCP) sentStewards() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var ids []string
	for _, cmd := range p.sent {
		ids = append(ids, cmd.Command.StewardID)
	}
	sort.Strings(ids)
	return ids
}

// recordingQuorumChecker is a QuorumChecker that records the stewards it was handed
// and returns them as one batch.
type recordingQuorumChecker struct {
	got []batchjob.StewardMeta
}

func (c *recordingQuorumChecker) Partition(stewards []batchjob.StewardMeta, _ int) [][]string {
	c.got = stewards
	ids := make([]string, len(stewards))
	for i, s := range stewards {
		ids[i] = s.ID
	}
	return [][]string{ids}
}

// TestRollingBatchExecutor_TargetsAreAuthorizedSet verifies that Execute
// dispatches only to job.Targets and persists them unchanged, even when the
// fleet query knows about many more stewards and the job's TenantID is empty.
func TestRollingBatchExecutor_TargetsAreAuthorizedSet(t *testing.T) {
	for _, tenantID := range []string{"tenant-1", ""} {
		t.Run("tenant="+tenantID, func(t *testing.T) {
			f := newExecutorFixture(t, "s-a", "s-b", "s-c", "s-d", "s-e")
			defer f.cleanup()

			job := newPendingJob("job-targets", 10)
			job.TenantID = tenantID
			job.Targets = []string{"s-a", "s-c"}
			require.NoError(t, f.store.CreateBatchJob(f.ctx, job))
			require.NoError(t, f.store.UpdateBatchTargets(f.ctx, job.ID, job.Targets))

			d := f.driveAllSucceed(t)
			defer d.stop()

			require.NoError(t, f.executor.Execute(f.ctx, job))

			assert.Equal(t, []string{"s-a", "s-c"}, f.cp.sentStewards())
			assert.Equal(t, []string{"s-a", "s-c"}, job.Targets)
			got, err := f.store.GetBatchJob(f.ctx, job.ID)
			require.NoError(t, err)
			assert.Equal(t, []string{"s-a", "s-c"}, got.Targets)
			assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
		})
	}
}

// TestRollingBatchExecutor_QuorumCheckerOnlyTargets verifies the quorum checker
// is handed metadata for the targets only, and an unknown target is still
// partitioned (with no metadata) and dispatched.
func TestRollingBatchExecutor_QuorumCheckerOnlyTargets(t *testing.T) {
	f := newExecutorFixture(t, "s-a", "s-b", "s-c")
	defer f.cleanup()
	qc := &recordingQuorumChecker{}
	fq := newTestFleetQuery("s-a", "s-b", "s-c")
	exec := batchjob.NewRollingBatchExecutor(f.store, fq, f.publisher, qc, logging.NewNoopLogger())

	job := newPendingJob("job-quorum", 10)
	job.Targets = []string{"s-b", "s-ghost"}
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	d := f.driveAllSucceed(t)
	defer d.stop()

	require.NoError(t, exec.Execute(f.ctx, job))

	var partitioned []string
	for _, m := range qc.got {
		partitioned = append(partitioned, m.ID)
	}
	assert.Equal(t, []string{"s-b", "s-ghost"}, partitioned)
	assert.Equal(t, []string{"s-b", "s-ghost"}, f.cp.sentStewards())
}

// TestRollingBatchExecutor_FleetQueryGetsTargetIDsOnly verifies the fleet query
// is called with the target IDs (deduplicated) and never with the selector.
func TestRollingBatchExecutor_FleetQueryGetsTargetIDsOnly(t *testing.T) {
	f := newExecutorFixture(t, "s-a", "s-b")
	defer f.cleanup()
	fq := newTestFleetQuery("s-a", "s-b")
	exec := batchjob.NewRollingBatchExecutor(f.store, fq, f.publisher, &recordingQuorumChecker{}, logging.NewNoopLogger())

	job := newPendingJob("job-lookup", 10)
	job.Selector = "tag:never-resolved"
	job.Targets = []string{"s-a", "s-a", "s-b"}
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	d := f.driveAllSucceed(t)
	defer d.stop()

	require.NoError(t, exec.Execute(f.ctx, job))

	assert.Equal(t, [][]string{{"s-a", "s-b"}}, fq.calls())
	assert.Equal(t, []string{"s-a", "s-b"}, f.cp.sentStewards(), "duplicates dispatched once")
}

// TestRollingBatchExecutor_FleetLookupErrorDispatchesNothing verifies that when
// the quorum-aware path cannot look up target metadata, Execute returns the
// lookup error, dispatches no commands, and leaves the job pending.
func TestRollingBatchExecutor_FleetLookupErrorDispatchesNothing(t *testing.T) {
	f := newExecutorFixture(t, "s-a", "s-b")
	defer f.cleanup()
	lookupErr := errors.New("fleet source unavailable")
	fq := newTestFleetQuery("s-a", "s-b")
	fq.err = lookupErr
	qc := &recordingQuorumChecker{}
	exec := batchjob.NewRollingBatchExecutor(f.store, fq, f.publisher, qc, logging.NewNoopLogger())

	job := newPendingJob("job-lookup-err", 10)
	job.Targets = []string{"s-a", "s-b"}
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	err := exec.Execute(f.ctx, job)
	require.Error(t, err)
	assert.ErrorIs(t, err, lookupErr)
	assert.Contains(t, err.Error(), "fleet lookup")

	assert.Equal(t, [][]string{{"s-a", "s-b"}}, fq.calls(), "lookup attempted with the targets")
	assert.Empty(t, qc.got, "quorum checker must not partition after a failed lookup")
	assert.Zero(t, f.cp.sentCount(), "no commands dispatched after a failed lookup")

	got, getErr := f.store.GetBatchJob(f.ctx, job.ID)
	require.NoError(t, getErr)
	assert.Equal(t, business.BatchJobStatusPending, got.Status)
	assert.Empty(t, got.Steps)
}

// TestRollingBatchExecutor_EmptyTargetsCompletes verifies a job with no targets
// completes without dispatching to anyone in the fleet.
func TestRollingBatchExecutor_EmptyTargetsCompletes(t *testing.T) {
	f := newExecutorFixture(t, "s-a", "s-b")
	defer f.cleanup()

	job := newPendingJob("job-empty", 10)
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	require.NoError(t, f.executor.Execute(f.ctx, job))

	assert.Zero(t, f.cp.sentCount())
	got, err := f.store.GetBatchJob(f.ctx, job.ID)
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
}

// TestRollingBatchExecutor_RollbackOnBatchFailure is the REQUIRED test:
// 4 stewards, 2 batches of 2, PreviousConfigRef="v1"; batch 0 succeeds, batch 1 fails
// → CommandSyncConfig with config_ref="v1" dispatched to batch-0 stewards,
// batch-0 step status = rolled_back, job status = rolled_back.
func TestRollingBatchExecutor_RollbackOnBatchFailure(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2", "s-3")
	defer f.cleanup()

	job := newPendingJob("job-rollback", 2)
	job.Targets = f.ids
	job.Config.PreviousConfigRef = "v1"
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	// Fail s-2 and s-3 (batch 1) on every dispatch; succeed s-0 and s-1 (batch 0) always.
	batch1 := map[string]bool{"s-2": true, "s-3": true}
	d := newCompletionDriver(t, f.cp, f.publisher, func(stewardID string) bool {
		return batch1[stewardID]
	})
	d.start(f.ctx)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))

	got, err := f.store.GetBatchJob(f.ctx, "job-rollback")
	require.NoError(t, err)

	// [REQUIRED]: job must be rolled_back.
	assert.Equal(t, business.BatchJobStatusRolledBack, got.Status)

	// [REQUIRED]: batch-0 step must be rolled_back.
	require.Len(t, got.Steps, 2, "step 0 (rolled_back) + step 1 (failed) must be persisted")
	var step0 *business.BatchStep
	for i := range got.Steps {
		if got.Steps[i].Index == 0 {
			step0 = &got.Steps[i]
		}
	}
	require.NotNil(t, step0, "step 0 must be persisted")
	assert.Equal(t, business.BatchStepStatusRolledBack, step0.Status)

	// [REQUIRED]: 6 total commands — 2 forward batch 0, 2 forward batch 1, 2 rollback batch 0.
	assert.Equal(t, 6, f.cp.sentCount())

	// [REQUIRED]: 2 rollback commands carry config_ref="v1", targeting s-0 and s-1.
	rollbackCmds := f.cp.sentWithParam("config_ref", "v1")
	require.Len(t, rollbackCmds, 2, "exactly 2 rollback dispatches must carry config_ref=v1")
	targets := map[string]bool{}
	for _, cmd := range rollbackCmds {
		targets[cmd.Command.StewardID] = true
	}
	assert.True(t, targets["s-0"], "rollback must target s-0")
	assert.True(t, targets["s-1"], "rollback must target s-1")
}

// TestRollingBatchExecutor_NoRollbackWhenNoPreviousConfigRef is the REQUIRED test:
// PreviousConfigRef empty → batch failure transitions job to paused only;
// no rollback dispatch is sent.
func TestRollingBatchExecutor_NoRollbackWhenNoPreviousConfigRef(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2", "s-3")
	defer f.cleanup()

	job := newPendingJob("job-no-rollback", 2)
	job.Targets = f.ids
	// PreviousConfigRef intentionally left empty.
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	batch1 := map[string]bool{"s-2": true, "s-3": true}
	d := newCompletionDriver(t, f.cp, f.publisher, func(stewardID string) bool {
		return batch1[stewardID]
	})
	d.start(f.ctx)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))

	got, err := f.store.GetBatchJob(f.ctx, "job-no-rollback")
	require.NoError(t, err)

	// [REQUIRED]: job must be paused — not rolled_back, not failed.
	assert.Equal(t, business.BatchJobStatusPaused, got.Status)

	// [REQUIRED]: only 4 commands sent (batch 0 + batch 1 forward), no rollback dispatch.
	assert.Equal(t, 4, f.cp.sentCount(),
		"no rollback commands must be sent when PreviousConfigRef is empty")

	// No command carries a config_ref param.
	assert.Empty(t, f.cp.sentWithParam("config_ref", "v1"),
		"no rollback dispatch must be sent when PreviousConfigRef is empty")
}

// TestRollingBatchExecutor_RollbackBatchZeroFailurePauses is the REQUIRED test for
// the len(completedSteps) == 0 branch in rollbackAppliedSteps: PreviousConfigRef is
// set AND batch 0 itself fails, so rollbackAppliedSteps is invoked but finds no
// completed steps to undo → job → paused, no compensating dispatch is sent.
func TestRollingBatchExecutor_RollbackBatchZeroFailurePauses(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2", "s-3")
	defer f.cleanup()

	job := newPendingJob("job-rollback-batch0", 2)
	job.Targets = f.ids
	job.Config.PreviousConfigRef = "v1" // baseline set → routes through rollbackAppliedSteps
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	// Fail the first steward seen (in batch 0), so batch 0 fails before any step completes.
	d := f.driveFirstFails(t)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))

	got, err := f.store.GetBatchJob(f.ctx, "job-rollback-batch0")
	require.NoError(t, err)

	// [REQUIRED]: rollbackAppliedSteps entered with zero completed steps → job paused.
	assert.Equal(t, business.BatchJobStatusPaused, got.Status,
		"job must be paused when batch 0 fails with no prior completed steps")

	// [REQUIRED]: only batch 0 dispatched (2 commands); batch 1 never dispatched and
	// no compensating rollback dispatch is sent (nothing to undo).
	assert.Equal(t, 2, f.cp.sentCount(),
		"only batch 0 forward dispatch; no rollback or batch 1 commands")

	// No command carries a config_ref param — no compensating dispatch occurred.
	assert.Empty(t, f.cp.sentWithParam("config_ref", "v1"),
		"no rollback dispatch when there are no completed steps to undo")

	// Only step 0 persisted, and it is failed.
	require.Len(t, got.Steps, 1, "only step 0 should be persisted")
	assert.Equal(t, business.BatchStepStatusFailed, got.Steps[0].Status)
	assert.NotEmpty(t, got.Steps[0].FailedIDs, "failed IDs must be recorded")
}

// TestRollingBatchExecutor_RollbackDispatchFailureTransitionsJobFailed verifies that
// when compensating dispatch fails for all target stewards, the job transitions to
// failed rather than rolled_back.
func TestRollingBatchExecutor_RollbackDispatchFailureTransitionsJobFailed(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2", "s-3")
	defer f.cleanup()

	job := newPendingJob("job-rollback-fail", 2)
	job.Targets = f.ids
	job.Config.PreviousConfigRef = "v1"
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	// Stateful driver: track per-steward dispatch count.
	// s-2, s-3: always fail (trigger rollback).
	// s-0, s-1: succeed forward (1st dispatch), fail rollback (2nd dispatch).
	var mu sync.Mutex
	dispatchCount := make(map[string]int)
	d := newCompletionDriver(t, f.cp, f.publisher, func(stewardID string) bool {
		mu.Lock()
		defer mu.Unlock()
		dispatchCount[stewardID]++
		n := dispatchCount[stewardID]
		if stewardID == "s-2" || stewardID == "s-3" {
			return true // always fail
		}
		return n > 1 // s-0, s-1: fail on 2nd dispatch (rollback)
	})
	d.start(f.ctx)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))

	got, err := f.store.GetBatchJob(f.ctx, "job-rollback-fail")
	require.NoError(t, err)

	// Rollback dispatch failed → job must be failed, not rolled_back.
	assert.Equal(t, business.BatchJobStatusFailed, got.Status)

	// 6 total commands: 2 forward batch 0, 2 forward batch 1, 2 rollback batch 0.
	assert.Equal(t, 6, f.cp.sentCount())
}

// staticTermSource is a minimal TermSource test double that returns a fixed term.
// It is not a mock of commands.Publisher — it only satisfies the commands.TermSource
// interface, exactly as the pattern established by #3390.
type staticTermSource struct {
	term uint64
}

func (s *staticTermSource) GetTerm() uint64 { return s.term }

// TestRollingBatchExecutor_DispatchBatch_StampsRaftTerm is the REQUIRED test
// (Issue #3545): proves that every CommandSyncConfig published via
// RollingBatchExecutor.dispatchBatch carries the current Raft term as stamped
// by the configured TermSource, using a real commands.Publisher and only a
// minimal TermSource test double.
func TestRollingBatchExecutor_DispatchBatch_StampsRaftTerm(t *testing.T) {
	const wantTerm uint64 = 99

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cp := newExecutorTestCP()
	logger := logging.NewNoopLogger()

	pub, err := commands.New(&commands.Config{
		ControlPlane: cp,
		TermSource:   &staticTermSource{term: wantTerm},
		Logger:       logger,
	})
	require.NoError(t, err)
	require.NoError(t, pub.Start(ctx))

	store := newTestBatchJobStore()
	require.NoError(t, store.Initialize(ctx))

	exec := batchjob.NewRollingBatchExecutor(
		store,
		newTestFleetQuery("s-0", "s-1", "s-2"),
		pub,
		nil,
		logger,
	)

	job := newPendingJob("job-term", 10)
	job.Targets = []string{"s-0", "s-1", "s-2"}
	require.NoError(t, store.CreateBatchJob(ctx, job))

	d := newCompletionDriver(t, cp, pub, func(_ string) bool { return false })
	d.start(ctx)
	defer d.stop()

	require.NoError(t, exec.Execute(ctx, job))

	// All 3 stewards dispatched in a single batch.
	require.Equal(t, 3, cp.sentCount(), "all 3 stewards must receive a command")

	cp.mu.Lock()
	sent := make([]*controlplaneTypes.SignedCommand, len(cp.sent))
	copy(sent, cp.sent)
	cp.mu.Unlock()

	for _, cmd := range sent {
		assert.Equal(t, wantTerm, cmd.Command.Term,
			"command to steward %s must carry term %d from TermSource",
			cmd.Command.StewardID, wantTerm)
	}
}

// TestRollingBatchExecutor_ContextCancellation verifies that Execute returns
// ctx.Err() when the context is cancelled while waiting for batch completion.
func TestRollingBatchExecutor_ContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cp := newExecutorTestCP()
	logger := logging.NewNoopLogger()
	pub, err := commands.New(&commands.Config{ControlPlane: cp, Logger: logger})
	require.NoError(t, err)
	require.NoError(t, pub.Start(ctx))

	store := newTestBatchJobStore()
	require.NoError(t, store.Initialize(ctx))

	exec := batchjob.NewRollingBatchExecutor(
		store,
		newTestFleetQuery("s-0"),
		pub,
		nil,
		logger,
	)

	job := newPendingJob("job-cancel", 10)
	job.Targets = []string{"s-0"}
	require.NoError(t, store.CreateBatchJob(ctx, job))

	// Run Execute in a goroutine (no driver — commands never complete).
	errCh := make(chan error, 1)
	go func() { errCh <- exec.Execute(ctx, job) }()

	// Cancel once the first command is dispatched so Execute is blocked in dispatchBatch.
	require.Eventually(t, func() bool { return cp.sentCount() > 0 }, 5*time.Second, time.Millisecond,
		"command must be dispatched before cancellation")
	cancel()

	select {
	case execErr := <-errCh:
		require.ErrorIs(t, execErr, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("Execute did not return after context cancellation")
	}
}

// A steward the lockdown gate refuses is skipped, not failed: the step completes
// for the others, no rollback or pause is triggered, and the refused steward
// receives nothing (Issue #5665).
func TestRollingBatchExecutor_LockedDownStewardIsSkippedNotFailed(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-locked", "s-2")
	defer f.cleanup()
	f.cp.refuse = map[string]error{"s-locked": cpinterfaces.ErrStewardLockedDown}

	job := newPendingJob("job-locked", 10)
	job.Targets = f.ids
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	d := f.driveAllSucceed(t)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))

	got, err := f.store.GetBatchJob(f.ctx, "job-locked")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
	require.Len(t, got.Steps, 1)
	assert.Equal(t, business.BatchStepStatusCompleted, got.Steps[0].Status)
	assert.Empty(t, got.Steps[0].FailedIDs, "a refusal is not a failure")
	assert.Equal(t, []string{"s-0", "s-2"}, f.cp.sentStewards())
}

// A steward whose lockdown status cannot be read is a failed steward, not a
// skipped one: the step fails, nothing is sent to it, and the job follows the
// failure policy (paused when no baseline is set).
func TestRollingBatchExecutor_StatusUnavailableStewardFailsStep(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-unavailable", "s-2")
	defer f.cleanup()
	f.cp.refuse = map[string]error{"s-unavailable": cpinterfaces.ErrStewardStatusUnavailable}

	job := newPendingJob("job-unavailable", 10)
	job.Targets = f.ids
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	d := f.driveAllSucceed(t)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))

	got, err := f.store.GetBatchJob(f.ctx, "job-unavailable")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusPaused, got.Status)
	require.Len(t, got.Steps, 1)
	assert.Equal(t, business.BatchStepStatusFailed, got.Steps[0].Status)
	assert.Equal(t, []string{"s-unavailable"}, got.Steps[0].FailedIDs)
	assert.Equal(t, []string{"s-0", "s-2"}, f.cp.sentStewards())
}

// A rollback dispatch to a steward whose lockdown status cannot be read counts
// as a failed rollback steward and the job ends failed, not rolled_back.
func TestRollingBatchExecutor_RollbackStatusUnavailableTransitionsJobFailed(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2", "s-3")
	defer f.cleanup()
	f.cp.refuseRollback = map[string]error{"s-0": cpinterfaces.ErrStewardStatusUnavailable}

	job := newPendingJob("job-rollback-unavailable", 2)
	job.Targets = f.ids
	job.Config.PreviousConfigRef = "v1"
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	d := newCompletionDriver(t, f.cp, f.publisher, func(stewardID string) bool {
		return stewardID == "s-2" || stewardID == "s-3"
	})
	d.start(f.ctx)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))

	got, err := f.store.GetBatchJob(f.ctx, "job-rollback-unavailable")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusFailed, got.Status)

	rollbackSent := f.cp.sentWithParam("config_ref", "v1")
	require.Len(t, rollbackSent, 1, "only the readable steward receives the rollback")
	assert.Equal(t, "s-1", rollbackSent[0].Command.StewardID)
	assert.Equal(t, 5, f.cp.sentCount())
}

func stepByIndex(t *testing.T, job *business.BatchJob, index int) business.BatchStep {
	t.Helper()
	for _, s := range job.Steps {
		if s.Index == index {
			return s
		}
	}
	require.Failf(t, "step not found", "no step with index %d", index)
	return business.BatchStep{}
}

func stepOfSteward(job *business.BatchJob, stewardID string) (business.BatchStep, bool) {
	for _, s := range job.Steps {
		for _, id := range s.StewardIDs {
			if id == stewardID {
				return s, true
			}
		}
	}
	return business.BatchStep{}, false
}

func rollbackParam(cmd *controlplaneTypes.SignedCommand) (string, bool) {
	v, ok := cmd.Command.Params["rollback_job_id"]
	if !ok {
		return "", false
	}
	sv, _ := v.(string)
	return sv, true
}

func TestRollingBatchExecutor_RollbackRecordsStepRollbackJobID(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2")
	defer f.cleanup()

	job := newPendingJob("job-rb-id", 1)
	job.Targets = f.ids
	job.Config.PreviousConfigRef = "v1"
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	d := newCompletionDriver(t, f.cp, f.publisher, func(id string) bool { return id == "s-2" })
	d.start(f.ctx)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))

	got, err := f.store.GetBatchJob(f.ctx, "job-rb-id")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusRolledBack, got.Status)
	require.Len(t, got.Steps, 3)

	step0 := stepByIndex(t, got, 0)
	step1 := stepByIndex(t, got, 1)
	step2 := stepByIndex(t, got, 2)
	for _, s := range []business.BatchStep{step0, step1} {
		assert.Equal(t, business.BatchStepStatusRolledBack, s.Status)
		assert.NotEmpty(t, s.RollbackJobID)
		assert.NotEqual(t, got.ID, s.RollbackJobID)
	}
	assert.NotEqual(t, step0.RollbackJobID, step1.RollbackJobID)

	rollbackCmds := f.cp.sentWithParam("config_ref", "v1")
	require.Len(t, rollbackCmds, 2)
	for _, cmd := range rollbackCmds {
		step, ok := stepOfSteward(got, cmd.Command.StewardID)
		require.True(t, ok, "no step contains steward %s", cmd.Command.StewardID)
		param, ok := rollbackParam(cmd)
		require.True(t, ok, "rollback command must carry rollback_job_id")
		assert.Equal(t, step.RollbackJobID, param)
	}

	assert.Equal(t, business.BatchStepStatusFailed, step2.Status)
	assert.Empty(t, step2.RollbackJobID)

	f.cp.mu.Lock()
	defer f.cp.mu.Unlock()
	for _, cmd := range f.cp.sent {
		if _, isRollback := cmd.Command.Params["config_ref"]; !isRollback {
			_, has := cmd.Command.Params["rollback_job_id"]
			assert.False(t, has, "forward command to %s must not carry rollback_job_id", cmd.Command.StewardID)
		}
	}
}

func TestRollingBatchExecutor_RollbackJobIDSavedBeforeDispatch(t *testing.T) {
	t.Run("stored before the first command of a step", func(t *testing.T) {
		f := newExecutorFixture(t, "s-0", "s-1", "s-2", "s-3", "s-4")
		defer f.cleanup()

		job := newPendingJob("job-rb-order", 2)
		job.Targets = f.ids
		job.Config.PreviousConfigRef = "v1"
		require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

		type observation struct {
			steward     string
			param       string
			stepIndex   int
			storedID    string
			storedState business.BatchStepStatus
			found       bool
			getErr      error
		}
		var obsMu sync.Mutex
		var observations []observation
		f.cp.mu.Lock()
		f.cp.onSend = func(cmd *controlplaneTypes.SignedCommand) {
			param, ok := rollbackParam(cmd)
			if !ok {
				return
			}
			o := observation{steward: cmd.Command.StewardID, param: param}
			cur, err := f.store.GetBatchJob(f.ctx, job.ID)
			o.getErr = err
			if err == nil {
				step, found := stepOfSteward(cur, cmd.Command.StewardID)
				o.found = found
				o.stepIndex = step.Index
				o.storedID = step.RollbackJobID
				o.storedState = step.Status
			}
			obsMu.Lock()
			observations = append(observations, o)
			obsMu.Unlock()
		}
		f.cp.mu.Unlock()

		d := newCompletionDriver(t, f.cp, f.publisher, func(id string) bool { return id == "s-4" })
		d.start(f.ctx)
		defer d.stop()

		require.NoError(t, f.executor.Execute(f.ctx, job))

		obsMu.Lock()
		defer obsMu.Unlock()
		require.Len(t, observations, 4)
		idByStep := map[int]string{}
		for _, o := range observations {
			require.NoError(t, o.getErr)
			require.True(t, o.found)
			assert.NotEmpty(t, o.storedID, "ID must be stored when the command to %s is sent", o.steward)
			assert.Equal(t, o.param, o.storedID)
			assert.Equal(t, business.BatchStepStatusCompleted, o.storedState)
			if prev, seen := idByStep[o.stepIndex]; seen {
				assert.Equal(t, prev, o.param, "commands of one step share the ID")
			}
			idByStep[o.stepIndex] = o.param
		}
		require.Len(t, idByStep, 2)
		assert.NotEqual(t, idByStep[0], idByStep[1])
	})

	t.Run("kept when a steward's rollback send fails", func(t *testing.T) {
		f := newExecutorFixture(t, "s-0", "s-1", "s-2", "s-3")
		defer f.cleanup()
		f.cp.refuseRollback = map[string]error{"s-0": errors.New("send refused")}

		job := newPendingJob("job-rb-kept", 2)
		job.Targets = f.ids
		job.Config.PreviousConfigRef = "v1"
		require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

		d := newCompletionDriver(t, f.cp, f.publisher, func(id string) bool { return id == "s-2" || id == "s-3" })
		d.start(f.ctx)
		defer d.stop()

		require.NoError(t, f.executor.Execute(f.ctx, job))

		got, err := f.store.GetBatchJob(f.ctx, job.ID)
		require.NoError(t, err)
		assert.Equal(t, business.BatchJobStatusFailed, got.Status)
		step0 := stepByIndex(t, got, 0)
		assert.Equal(t, business.BatchStepStatusCompleted, step0.Status)
		require.NotEmpty(t, step0.RollbackJobID)

		rollbackCmds := f.cp.sentWithParam("config_ref", "v1")
		require.Len(t, rollbackCmds, 1)
		assert.Equal(t, "s-1", rollbackCmds[0].Command.StewardID)
		param, _ := rollbackParam(rollbackCmds[0])
		assert.Equal(t, step0.RollbackJobID, param)
	})
}

// rollbackIDSaveFailingStore is a fault-injecting decorator over the real store, not a mock.
type rollbackIDSaveFailingStore struct {
	business.BatchJobStore
	refused atomic.Int32
}

func (s *rollbackIDSaveFailingStore) UpdateBatchStep(ctx context.Context, jobID string, step business.BatchStep) error {
	if step.Status == business.BatchStepStatusCompleted && step.RollbackJobID != "" {
		s.refused.Add(1)
		return errors.New("injected save failure")
	}
	return s.BatchJobStore.UpdateBatchStep(ctx, jobID, step)
}

func TestRollingBatchExecutor_RollbackDispatchesWhenRollbackJobIDSaveFails(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2", "s-3")
	defer f.cleanup()

	store := &rollbackIDSaveFailingStore{BatchJobStore: f.store}
	exec := batchjob.NewRollingBatchExecutor(store, newTestFleetQuery(f.ids...), f.publisher, nil, logging.NewNoopLogger())

	job := newPendingJob("job-rb-save-fails", 2)
	job.Targets = f.ids
	job.Config.PreviousConfigRef = "v1"
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	d := newCompletionDriver(t, f.cp, f.publisher, func(id string) bool { return id == "s-2" || id == "s-3" })
	d.start(f.ctx)
	defer d.stop()

	require.NoError(t, exec.Execute(f.ctx, job))

	rollbackCmds := f.cp.sentWithParam("config_ref", "v1")
	require.Len(t, rollbackCmds, 2)
	targets := map[string]bool{}
	var wantID string
	for _, cmd := range rollbackCmds {
		targets[cmd.Command.StewardID] = true
		param, ok := rollbackParam(cmd)
		require.True(t, ok)
		require.NotEmpty(t, param)
		if wantID == "" {
			wantID = param
		}
		assert.Equal(t, wantID, param)
	}
	assert.True(t, targets["s-0"])
	assert.True(t, targets["s-1"])
	assert.Equal(t, int32(1), store.refused.Load(), "the one completed step has one pre-dispatch save")

	got, err := f.store.GetBatchJob(f.ctx, job.ID)
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusRolledBack, got.Status)
	step0 := stepByIndex(t, got, 0)
	assert.Equal(t, business.BatchStepStatusRolledBack, step0.Status)
	assert.Equal(t, wantID, step0.RollbackJobID)
}

// ----------------------------------------------------------------------------
// Operator control: pause, resume, cancel.
// ----------------------------------------------------------------------------

func (p *executorTestCP) setOnSend(hook func(cmd *controlplaneTypes.SignedCommand)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onSend = hook
}

func isRollbackCmd(cmd *controlplaneTypes.SignedCommand) bool {
	_, ok := cmd.Command.Params["config_ref"]
	return ok
}

// forwardCounts returns the number of forward (non-rollback) commands per steward ID.
func (p *executorTestCP) forwardCounts() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	counts := map[string]int{}
	for _, cmd := range p.sent {
		if !isRollbackCmd(cmd) {
			counts[cmd.Command.StewardID]++
		}
	}
	return counts
}

// onFirstForwardTo returns an onSend hook that runs action once, for the first
// forward command to stewardID, on the executor's goroutine.
func onFirstForwardTo(stewardID string, action func()) func(cmd *controlplaneTypes.SignedCommand) {
	var once sync.Once
	return func(cmd *controlplaneTypes.SignedCommand) {
		if cmd.Command.StewardID == stewardID && !isRollbackCmd(cmd) {
			once.Do(action)
		}
	}
}

func (f *executorFixture) getJob(t *testing.T, id string) *business.BatchJob {
	t.Helper()
	got, err := f.store.GetBatchJob(f.ctx, id)
	require.NoError(t, err)
	return got
}

func (f *executorFixture) createJob(t *testing.T, id string, batchSize int, baseline string) *business.BatchJob {
	t.Helper()
	job := newPendingJob(id, batchSize)
	job.Targets = f.ids
	job.Config.PreviousConfigRef = baseline
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))
	return job
}

func stepIndexes(job *business.BatchJob) []int {
	idx := make([]int, 0, len(job.Steps))
	for _, s := range job.Steps {
		idx = append(idx, s.Index)
	}
	sort.Ints(idx)
	return idx
}

// controlHookStore is a fault-injecting decorator over the real store, not a mock.
// afterStepSave runs after every successful UpdateBatchStep; beforeStartStep runs
// before StartBatchStep reaches the real store; getErr, when it returns an error,
// makes GetBatchJob fail.
type controlHookStore struct {
	business.BatchJobStore
	afterStepSave   func(step business.BatchStep)
	beforeStartStep func(step business.BatchStep)
	getErr          func() error
}

func (s *controlHookStore) StartBatchStep(ctx context.Context, jobID string, step business.BatchStep, controlActions int) error {
	if s.beforeStartStep != nil {
		s.beforeStartStep(step)
	}
	return s.BatchJobStore.StartBatchStep(ctx, jobID, step, controlActions)
}

func (s *controlHookStore) UpdateBatchStep(ctx context.Context, jobID string, step business.BatchStep) error {
	if err := s.BatchJobStore.UpdateBatchStep(ctx, jobID, step); err != nil {
		return err
	}
	if s.afterStepSave != nil {
		s.afterStepSave(step)
	}
	return nil
}

func (s *controlHookStore) GetBatchJob(ctx context.Context, id string) (*business.BatchJob, error) {
	if s.getErr != nil {
		if err := s.getErr(); err != nil {
			return nil, err
		}
	}
	return s.BatchJobStore.GetBatchJob(ctx, id)
}

func TestRollingBatchExecutor_CancelStopsRemainingWaves(t *testing.T) {
	cases := []struct {
		name     string
		baseline string
		fails    bool
	}{
		{name: "with PreviousConfigRef", baseline: "v1"},
		{name: "without PreviousConfigRef"},
		{name: "wave 0 fails after the cancel, with PreviousConfigRef", baseline: "v1", fails: true},
		{name: "wave 0 fails after the cancel, without PreviousConfigRef", fails: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newExecutorFixture(t, "s-0", "s-1", "s-2")
			defer f.cleanup()
			job := f.createJob(t, "job-cancel-waves", 1, tc.baseline)

			var cancelErr error
			f.cp.setOnSend(onFirstForwardTo("s-0", func() {
				_, cancelErr = batchjob.Cancel(f.ctx, f.store, job.ID, "op-cancel")
			}))
			d := newCompletionDriver(t, f.cp, f.publisher, func(id string) bool { return tc.fails && id == "s-0" })
			d.start(f.ctx)
			defer d.stop()

			require.NoError(t, f.executor.Execute(f.ctx, job))
			require.NoError(t, cancelErr)

			got := f.getJob(t, job.ID)
			step0 := stepByIndex(t, got, 0)
			if tc.fails {
				assert.Equal(t, business.BatchStepStatusFailed, step0.Status)
			} else {
				assert.Equal(t, business.BatchStepStatusCompleted, step0.Status)
			}
			assert.NotNil(t, step0.CompletedAt)
			require.Len(t, got.Steps, 1)
			assert.Equal(t, []string{"s-0"}, f.cp.sentStewards(), "nothing reaches the stewards of waves 1 and 2")
			assert.Equal(t, business.BatchJobStatusCancelled, got.Status)
			assert.Equal(t, business.BatchJobStatusCancelled, job.Status)
		})
	}
}

func TestRollingBatchExecutor_PauseThenResume(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2")
	defer f.cleanup()
	job := f.createJob(t, "job-pause-resume", 1, "")

	var pauseErr error
	f.cp.setOnSend(onFirstForwardTo("s-0", func() {
		_, pauseErr = batchjob.Pause(f.ctx, f.store, job.ID, "op-alice")
	}))
	d := f.driveAllSucceed(t)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))
	require.NoError(t, pauseErr)

	paused := f.getJob(t, job.ID)
	assert.Equal(t, business.BatchJobStatusPaused, paused.Status)
	assert.Equal(t, business.BatchJobPauseReasonOperator, paused.PauseReason)
	assert.Equal(t, business.BatchJobStatusPaused, job.Status)
	assert.Equal(t, []string{"s-0"}, f.cp.sentStewards(), "no command to a later wave while paused")
	assert.Equal(t, business.BatchStepStatusCompleted, stepByIndex(t, paused, 0).Status)

	f.cp.setOnSend(nil)
	resumed, run, err := f.executor.Resume(f.ctx, job.ID, "op-bob")
	require.NoError(t, err)
	require.NotNil(t, run)
	assert.Equal(t, business.BatchJobStatusRunning, resumed.Status)
	require.NoError(t, run(f.ctx))
	assert.Equal(t, business.BatchJobStatusRunning, resumed.Status, "the run works on its own copy of the job")

	got := f.getJob(t, job.ID)
	assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
	assert.Equal(t, map[string]int{"s-0": 1, "s-1": 1, "s-2": 1}, f.cp.forwardCounts())
	assert.Equal(t, []int{0, 1, 2}, stepIndexes(got))
	for _, s := range got.Steps {
		assert.Equal(t, business.BatchStepStatusCompleted, s.Status)
	}
	require.Len(t, got.ControlActions, 2)
	assert.Equal(t, business.BatchJobActionPause, got.ControlActions[0].Action)
	assert.Equal(t, "op-alice", got.ControlActions[0].Actor)
	assert.Equal(t, business.BatchJobActionResume, got.ControlActions[1].Action)
	assert.Equal(t, "op-bob", got.ControlActions[1].Actor)
	assert.False(t, got.ControlActions[0].At.IsZero())
}

func TestRollingBatchExecutor_ResumeRefusedAfterFailurePause(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2")
	defer f.cleanup()
	job := f.createJob(t, "job-resume-refused", 1, "")

	d := f.driveFirstFails(t)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))
	got := f.getJob(t, job.ID)
	require.Equal(t, business.BatchJobStatusPaused, got.Status)
	require.Equal(t, business.BatchJobPauseReasonStepFailed, got.PauseReason)

	resumed, run, err := f.executor.Resume(f.ctx, job.ID, "op-alice")
	require.ErrorIs(t, err, batchjob.ErrActionNotAllowed)
	assert.Nil(t, resumed)
	assert.Nil(t, run)
	got = f.getJob(t, job.ID)
	assert.Empty(t, got.ControlActions)
	assert.Equal(t, business.BatchJobStatusPaused, got.Status)
	assert.Equal(t, 1, f.cp.sentCount(), "no further command after a refused resume")

	cancelled, err := batchjob.Cancel(f.ctx, f.store, job.ID, "op-carol")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusCancelled, cancelled.Status)
	assert.Equal(t, business.BatchJobStatusCancelled, f.getJob(t, job.ID).Status)
	assert.Equal(t, 1, f.cp.sentCount())
}

func TestRollingBatchExecutor_PauseWhilePendingThenResume(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2")
	defer f.cleanup()
	job := f.createJob(t, "job-pause-pending", 1, "")

	_, err := batchjob.Pause(f.ctx, f.store, job.ID, "op-alice")
	require.NoError(t, err)

	require.NoError(t, f.executor.Execute(f.ctx, job))
	assert.Zero(t, f.cp.sentCount())
	assert.Equal(t, business.BatchJobStatusPaused, f.getJob(t, job.ID).Status)
	assert.Equal(t, business.BatchJobStatusPaused, job.Status)
	assert.Empty(t, f.getJob(t, job.ID).Steps)

	d := f.driveAllSucceed(t)
	defer d.stop()
	_, run, err := f.executor.Resume(f.ctx, job.ID, "op-alice")
	require.NoError(t, err)
	require.NoError(t, run(f.ctx))

	got := f.getJob(t, job.ID)
	assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
	assert.Equal(t, map[string]int{"s-0": 1, "s-1": 1, "s-2": 1}, f.cp.forwardCounts())
	assert.Equal(t, []int{0, 1, 2}, stepIndexes(got))
}

func TestRollingBatchExecutor_CancelWhilePendingSendsNothing(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1")
	defer f.cleanup()
	job := f.createJob(t, "job-cancel-pending", 1, "v1")

	_, err := batchjob.Cancel(f.ctx, f.store, job.ID, "op-alice")
	require.NoError(t, err)

	require.NoError(t, f.executor.Execute(f.ctx, job))
	assert.Zero(t, f.cp.sentCount())
	got := f.getJob(t, job.ID)
	assert.Equal(t, business.BatchJobStatusCancelled, got.Status)
	assert.Equal(t, business.BatchJobStatusCancelled, job.Status)
	assert.Empty(t, got.Steps)
}

func TestRollingBatchExecutor_OperatorPauseThenWaveFailsRelabelsPause(t *testing.T) {
	for _, baseline := range []string{"", "v1"} {
		t.Run("baseline="+baseline, func(t *testing.T) {
			f := newExecutorFixture(t, "s-0", "s-1", "s-2")
			defer f.cleanup()
			job := f.createJob(t, "job-pause-then-fail", 1, baseline)

			var pauseErr error
			f.cp.setOnSend(onFirstForwardTo("s-0", func() {
				_, pauseErr = batchjob.Pause(f.ctx, f.store, job.ID, "op-alice")
			}))
			d := f.driveFirstFails(t)
			defer d.stop()

			require.NoError(t, f.executor.Execute(f.ctx, job))
			require.NoError(t, pauseErr)

			got := f.getJob(t, job.ID)
			assert.Equal(t, business.BatchJobStatusPaused, got.Status)
			assert.Equal(t, business.BatchJobPauseReasonStepFailed, got.PauseReason)
			assert.Equal(t, business.BatchJobStatusPaused, job.Status)
			assert.Equal(t, []string{"s-0"}, f.cp.sentStewards())

			_, run, err := f.executor.Resume(f.ctx, job.ID, "op-alice")
			require.ErrorIs(t, err, batchjob.ErrActionNotAllowed)
			assert.Nil(t, run)
			assert.Len(t, f.getJob(t, job.ID).ControlActions, 1, "only the pause is recorded")
		})
	}
}

func TestRollingBatchExecutor_PauseDuringLastWaveCompletesOnResume(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1")
	defer f.cleanup()
	job := f.createJob(t, "job-pause-last", 1, "")

	var pauseErr error
	f.cp.setOnSend(onFirstForwardTo("s-1", func() {
		_, pauseErr = batchjob.Pause(f.ctx, f.store, job.ID, "op-alice")
	}))
	d := f.driveAllSucceed(t)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))
	require.NoError(t, pauseErr)
	got := f.getJob(t, job.ID)
	assert.Equal(t, business.BatchJobStatusPaused, got.Status)
	assert.Equal(t, business.BatchJobStatusPaused, job.Status)
	assert.Equal(t, business.BatchStepStatusCompleted, stepByIndex(t, got, 1).Status)

	_, run, err := f.executor.Resume(f.ctx, job.ID, "op-alice")
	require.NoError(t, err)
	require.NoError(t, run(f.ctx))

	got = f.getJob(t, job.ID)
	assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
	assert.Equal(t, 2, f.cp.sentCount(), "nothing is sent after the resume")
	assert.Equal(t, []int{0, 1}, stepIndexes(got))
}

// After wave 0 settles, a pause and a resume land before the old run's next control
// read: the job is running again but belongs to the new run.
func TestRollingBatchExecutor_SupersededRunStops(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2")
	defer f.cleanup()
	job := f.createJob(t, "job-superseded", 1, "")

	var once sync.Once
	var pauseErr, resumeErr error
	var newRun func(context.Context) error
	store := &controlHookStore{BatchJobStore: f.store}
	store.afterStepSave = func(step business.BatchStep) {
		if step.Index != 0 || step.Status != business.BatchStepStatusCompleted {
			return
		}
		once.Do(func() {
			_, pauseErr = batchjob.Pause(f.ctx, f.store, job.ID, "op-alice")
			_, newRun, resumeErr = f.executor.Resume(f.ctx, job.ID, "op-alice")
		})
	}
	oldRun := batchjob.NewRollingBatchExecutor(store, newTestFleetQuery(f.ids...), f.publisher, nil, logging.NewNoopLogger())

	d := f.driveAllSucceed(t)
	defer d.stop()

	require.NoError(t, oldRun.Execute(f.ctx, job))
	require.NoError(t, pauseErr)
	require.NoError(t, resumeErr)
	assert.Equal(t, []string{"s-0"}, f.cp.sentStewards(), "the superseded run sends nothing after the resume")
	assert.Equal(t, business.BatchJobStatusRunning, f.getJob(t, job.ID).Status)

	require.NotNil(t, newRun, "the control hook must have resumed the job")
	require.NoError(t, newRun(f.ctx))
	got := f.getJob(t, job.ID)
	assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
	assert.Equal(t, map[string]int{"s-0": 1, "s-1": 1, "s-2": 1}, f.cp.forwardCounts())
	assert.Equal(t, []int{0, 1, 2}, stepIndexes(got))
}

func TestRollingBatchExecutor_CancelDuringRollbackStopsCompensation(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2")
	defer f.cleanup()
	job := f.createJob(t, "job-cancel-rollback", 1, "v1")

	var once sync.Once
	var cancelErr error
	f.cp.setOnSend(func(cmd *controlplaneTypes.SignedCommand) {
		if isRollbackCmd(cmd) {
			once.Do(func() { _, cancelErr = batchjob.Cancel(f.ctx, f.store, job.ID, "op-alice") })
		}
	})
	d := newCompletionDriver(t, f.cp, f.publisher, func(id string) bool { return id == "s-2" })
	d.start(f.ctx)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))
	require.NoError(t, cancelErr)

	rollbackCmds := f.cp.sentWithParam("config_ref", "v1")
	require.Len(t, rollbackCmds, 1, "no compensating command for the second completed step")
	assert.Equal(t, "s-0", rollbackCmds[0].Command.StewardID)

	got := f.getJob(t, job.ID)
	assert.Equal(t, business.BatchJobStatusCancelled, got.Status)
	assert.Equal(t, business.BatchJobStatusCancelled, job.Status)
	step1 := stepByIndex(t, got, 1)
	assert.Equal(t, business.BatchStepStatusCompleted, step1.Status)
	assert.Empty(t, step1.RollbackJobID, "no rollback job ID for a step that got no compensating command")
}

func TestRollingBatchExecutor_ResumeRefusedWhileStepRunning(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1")
	defer f.cleanup()
	job := f.createJob(t, "job-resume-running", 1, "")

	var pauseErr, resumeErr error
	f.cp.setOnSend(onFirstForwardTo("s-0", func() {
		_, pauseErr = batchjob.Pause(f.ctx, f.store, job.ID, "op-alice")
		_, _, resumeErr = f.executor.Resume(f.ctx, job.ID, "op-alice")
	}))
	d := f.driveAllSucceed(t)
	defer d.stop()

	require.NoError(t, f.executor.Execute(f.ctx, job))
	require.NoError(t, pauseErr)
	require.ErrorIs(t, resumeErr, batchjob.ErrActionNotAllowed)

	got := f.getJob(t, job.ID)
	assert.Equal(t, business.BatchJobStatusPaused, got.Status)
	assert.Len(t, got.ControlActions, 1)
	assert.Equal(t, []string{"s-0"}, f.cp.sentStewards())
}

func TestRollingBatchExecutor_ControlReadErrorStopsRun(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2")
	defer f.cleanup()
	job := f.createJob(t, "job-control-read-err", 1, "")

	readErr := errors.New("injected read failure")
	var failReads atomic.Bool
	store := &controlHookStore{BatchJobStore: f.store}
	store.afterStepSave = func(step business.BatchStep) {
		if step.Index == 0 && step.Status == business.BatchStepStatusCompleted {
			failReads.Store(true)
		}
	}
	store.getErr = func() error {
		if failReads.Load() {
			return readErr
		}
		return nil
	}
	exec := batchjob.NewRollingBatchExecutor(store, newTestFleetQuery(f.ids...), f.publisher, nil, logging.NewNoopLogger())

	d := f.driveAllSucceed(t)
	defer d.stop()

	err := exec.Execute(f.ctx, job)
	require.ErrorIs(t, err, readErr)
	assert.Equal(t, []string{"s-0"}, f.cp.sentStewards(), "nothing is sent after a failed control read")
	got := f.getJob(t, job.ID)
	assert.Equal(t, business.BatchJobStatusRunning, got.Status)
	assert.Len(t, got.Steps, 1)
}

// Resume 1, pause, resume 2 before either run starts: only run 2 owns the job,
// whichever run starts first.
func TestRollingBatchExecutor_ResumeRunGenerationIsExact(t *testing.T) {
	for _, order := range []string{"run 1 first", "run 2 first"} {
		t.Run(order, func(t *testing.T) {
			f := newExecutorFixture(t, "s-0", "s-1", "s-2")
			defer f.cleanup()
			job := f.createJob(t, "job-two-resumes", 1, "")

			var pauseErr error
			f.cp.setOnSend(onFirstForwardTo("s-0", func() {
				_, pauseErr = batchjob.Pause(f.ctx, f.store, job.ID, "op-alice")
			}))
			d := f.driveAllSucceed(t)
			defer d.stop()
			require.NoError(t, f.executor.Execute(f.ctx, job))
			require.NoError(t, pauseErr)
			f.cp.setOnSend(nil)

			_, run1, err := f.executor.Resume(f.ctx, job.ID, "op-bob")
			require.NoError(t, err)
			_, err = batchjob.Pause(f.ctx, f.store, job.ID, "op-alice")
			require.NoError(t, err)
			_, run2, err := f.executor.Resume(f.ctx, job.ID, "op-bob")
			require.NoError(t, err)

			before := f.cp.sentCount()
			if order == "run 1 first" {
				require.NoError(t, run1(f.ctx))
				assert.Equal(t, before, f.cp.sentCount(), "run 1 sends nothing")
				require.NoError(t, run2(f.ctx))
			} else {
				require.NoError(t, run2(f.ctx))
				afterRun2 := f.cp.sentCount()
				require.NoError(t, run1(f.ctx))
				assert.Equal(t, afterRun2, f.cp.sentCount(), "run 1 sends nothing")
			}

			got := f.getJob(t, job.ID)
			assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
			assert.Equal(t, map[string]int{"s-0": 1, "s-1": 1, "s-2": 1}, f.cp.forwardCounts())
			assert.Equal(t, []int{0, 1, 2}, stepIndexes(got))
		})
	}
}

// A superseded run that finds no wave left must not complete the job while the
// owning run's last wave is in flight.
func TestRollingBatchExecutor_SupersededRunDoesNotCompleteDuringLastWave(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1")
	defer f.cleanup()
	job := f.createJob(t, "job-superseded-last", 1, "")

	var pauseErr error
	f.cp.setOnSend(onFirstForwardTo("s-0", func() {
		_, pauseErr = batchjob.Pause(f.ctx, f.store, job.ID, "op-alice")
	}))
	d := newCompletionDriver(t, f.cp, f.publisher, func(id string) bool { return id == "s-1" })
	d.start(f.ctx)
	defer d.stop()
	require.NoError(t, f.executor.Execute(f.ctx, job))
	require.NoError(t, pauseErr)

	_, run1, err := f.executor.Resume(f.ctx, job.ID, "op-bob")
	require.NoError(t, err)
	_, err = batchjob.Pause(f.ctx, f.store, job.ID, "op-alice")
	require.NoError(t, err)
	_, run2, err := f.executor.Resume(f.ctx, job.ID, "op-bob")
	require.NoError(t, err)

	var run1Err error
	var statusAfterRun1 business.BatchJobStatus
	f.cp.setOnSend(onFirstForwardTo("s-1", func() {
		run1Err = run1(f.ctx)
		if cur, getErr := f.store.GetBatchJob(f.ctx, job.ID); getErr == nil {
			statusAfterRun1 = cur.Status
		}
	}))
	require.NoError(t, run2(f.ctx))
	require.NoError(t, run1Err)
	assert.Equal(t, business.BatchJobStatusRunning, statusAfterRun1, "run 1 leaves the job to run 2")

	got := f.getJob(t, job.ID)
	assert.Equal(t, business.BatchJobStatusPaused, got.Status)
	assert.Equal(t, business.BatchJobPauseReasonStepFailed, got.PauseReason)
	assert.Equal(t, map[string]int{"s-0": 1, "s-1": 1}, f.cp.forwardCounts())
}

// beforeStartOfStep returns a beforeStartStep hook that runs action once, for the step with index.
func beforeStartOfStep(index int, action func()) func(step business.BatchStep) {
	var once sync.Once
	return func(step business.BatchStep) {
		if step.Index == index {
			once.Do(action)
		}
	}
}

// The control action lands after the run's ownership read and before its wave claim.
func TestRollingBatchExecutor_RefusedWaveClaimSendsNothing(t *testing.T) {
	t.Run("cancel", func(t *testing.T) {
		f := newExecutorFixture(t, "s-0", "s-1", "s-2")
		defer f.cleanup()
		job := f.createJob(t, "job-claim-cancel", 1, "v1")

		var cancelErr error
		store := &controlHookStore{BatchJobStore: f.store}
		store.beforeStartStep = beforeStartOfStep(1, func() {
			_, cancelErr = batchjob.Cancel(f.ctx, f.store, job.ID, "op-alice")
		})
		exec := batchjob.NewRollingBatchExecutor(store, newTestFleetQuery(f.ids...), f.publisher, nil, logging.NewNoopLogger())
		d := f.driveAllSucceed(t)
		defer d.stop()

		require.NoError(t, exec.Execute(f.ctx, job))
		require.NoError(t, cancelErr)

		assert.Equal(t, []string{"s-0"}, f.cp.sentStewards())
		got := f.getJob(t, job.ID)
		assert.Equal(t, business.BatchJobStatusCancelled, got.Status)
		assert.Equal(t, business.BatchJobStatusCancelled, job.Status)
		assert.Equal(t, []int{0}, stepIndexes(got), "the refused step is not stored")
	})

	t.Run("pause and resume", func(t *testing.T) {
		f := newExecutorFixture(t, "s-0", "s-1", "s-2")
		defer f.cleanup()
		job := f.createJob(t, "job-claim-resume", 1, "")

		var pauseErr, resumeErr error
		var newRun func(context.Context) error
		store := &controlHookStore{BatchJobStore: f.store}
		store.beforeStartStep = beforeStartOfStep(1, func() {
			_, pauseErr = batchjob.Pause(f.ctx, f.store, job.ID, "op-alice")
			_, newRun, resumeErr = f.executor.Resume(f.ctx, job.ID, "op-bob")
		})
		oldRun := batchjob.NewRollingBatchExecutor(store, newTestFleetQuery(f.ids...), f.publisher, nil, logging.NewNoopLogger())
		d := f.driveAllSucceed(t)
		defer d.stop()

		require.NoError(t, oldRun.Execute(f.ctx, job))
		require.NoError(t, pauseErr)
		require.NoError(t, resumeErr)
		assert.Equal(t, []string{"s-0"}, f.cp.sentStewards(), "the old run sends nothing after its claim is refused")
		assert.Equal(t, []int{0}, stepIndexes(f.getJob(t, job.ID)))

		require.NotNil(t, newRun, "the control hook must have resumed the job")
		require.NoError(t, newRun(f.ctx))
		got := f.getJob(t, job.ID)
		assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
		assert.Equal(t, map[string]int{"s-0": 1, "s-1": 1, "s-2": 1}, f.cp.forwardCounts())
		assert.Equal(t, []int{0, 1, 2}, stepIndexes(got))
	})
}

func TestRollingBatchExecutor_ResumedRunIsSingleUse(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2")
	defer f.cleanup()
	job := f.createJob(t, "job-single-use", 1, "")

	_, err := batchjob.Pause(f.ctx, f.store, job.ID, "op-alice")
	require.NoError(t, err)
	require.NoError(t, f.executor.Execute(f.ctx, job))
	_, run, err := f.executor.Resume(f.ctx, job.ID, "op-alice")
	require.NoError(t, err)

	// The second call happens while the first run's wave 1 is in flight, when a
	// second run with the same generation would still own the job.
	var secondErr error
	secondCalled := false
	f.cp.setOnSend(onFirstForwardTo("s-1", func() {
		secondCalled = true
		secondErr = run(f.ctx)
	}))
	d := f.driveAllSucceed(t)
	defer d.stop()

	require.NoError(t, run(f.ctx))
	require.True(t, secondCalled)
	require.Error(t, secondErr)
	assert.Equal(t, map[string]int{"s-0": 1, "s-1": 1, "s-2": 1}, f.cp.forwardCounts())
	assert.Equal(t, []int{0, 1, 2}, stepIndexes(f.getJob(t, job.ID)))

	before := f.cp.sentCount()
	require.Error(t, run(f.ctx))
	assert.Equal(t, before, f.cp.sentCount())
}

// A stored step that is still pending did not start: its stewards are sent to, and
// the run's indexes continue after it.
func TestRollingBatchExecutor_PendingStepTargetsStillSent(t *testing.T) {
	f := newExecutorFixture(t, "s-0", "s-1", "s-2")
	defer f.cleanup()
	job := newPendingJob("job-pending-step", 1)
	job.Targets = f.ids
	job.Steps = []business.BatchStep{{Index: 4, StewardIDs: []string{"s-1"}, Status: business.BatchStepStatusPending}}
	require.NoError(t, f.store.CreateBatchJob(f.ctx, job))

	d := f.driveAllSucceed(t)
	defer d.stop()
	require.NoError(t, f.executor.Execute(f.ctx, job))

	got := f.getJob(t, job.ID)
	assert.Equal(t, business.BatchJobStatusCompleted, got.Status)
	assert.Equal(t, map[string]int{"s-0": 1, "s-1": 1, "s-2": 1}, f.cp.forwardCounts())
	assert.Equal(t, []int{4, 5, 6, 7}, stepIndexes(got))
	for _, index := range []int{5, 6, 7} {
		assert.Equal(t, business.BatchStepStatusCompleted, stepByIndex(t, got, index).Status)
	}
}
