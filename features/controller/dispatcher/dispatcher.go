// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package dispatcher drains the controller ExecutionQueue, sending pending
// script executions to stewards via the control plane.
//
// A per-device ownership lock (sync.Map[deviceID → chan struct{}] with capacity 1)
// ensures at most one job runs per steward at a time. The dispatcher fires on
// every heartbeat and on a configurable polling interval (default 30 s). On
// startup it fires once immediately to drain any executions queued before the
// dispatcher started.
package dispatcher

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/commands"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/signerchain"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	defaultPollInterval = 30 * time.Second
	// maxScriptContentBytes is the decoded size cap for script_content params.
	// gRPC default max recv is 4 MB; 1 MB decoded ≈ 1.33 MB base64 leaves margin.
	maxScriptContentBytes = 1 << 20 // 1 MiB

	// defaultLockGraceMultiplier is multiplied by an execution's own Timeout to
	// compute the per-device lock TTL used by the sweep. A value of 2 gives 100%
	// headroom above the declared script timeout before a lock is considered wedged.
	defaultLockGraceMultiplier = 2.0
)

// lockMetaEntry holds per-device lock metadata used by the TTL sweep and the
// cancel-release path. executionID is stored alongside acquiredAt so that
// ReleaseDeviceForCancelledExecution can verify that a late cancel does not
// accidentally release a lock now held by a newer execution for the same device.
type lockMetaEntry struct {
	acquiredAt  time.Time
	executionID string
	// lockTTL is exec.Timeout * lockGraceMultiplier. Zero means use d.defaultLockTTL.
	lockTTL time.Duration
	// commandID is the ID of the execute_script command sent for executionID. A
	// steward's receive-path refusal names it; HandleUnrecordedRejection matches
	// the refusal to the held execution by it.
	commandID string
}

// Dispatcher drains the ExecutionQueue and sends CommandExecuteScript to stewards.
//
// Per-device serialization: a capacity-1 channel stored in deviceLocks acts as
// a mutex for each steward. The lock is acquired BEFORE calling DequeueForDevice
// (so nothing is dequeued when the device is already busy) and is held while the
// execution is in flight. An execution that lost the slot before its command was
// sent is not sent.
//
// Four release paths ensure the lock is never held permanently:
//  1. handleCompletionEvent (normal completion), or a dispatch that sent nothing
//  2. TTL sweep in poll (no completion event within lockTTL)
//  3. ReleaseDeviceForCancelledExecution (a cancel or an expiry served by this node)
//  4. releaseEndedLocks in poll (the execution ended on another node)
type Dispatcher struct {
	queue              *script.ExecutionQueue
	controlPlane       controlplaneInterfaces.ControlPlaneProvider
	signer             signature.Signer                       // optional; when nil commands are sent unsigned
	signerChains       *signerchain.SignerChainBuilder        // optional; attaches the signer chain (#5724)
	isLocallyConnected func(stewardID string) bool            // optional; nil = dispatch to every queued device
	termSource         TermSource                             // optional; when nil commands carry term 0
	signingVersions    controlplaneTypes.SigningVersionSource // optional; nil signs every command over v2
	requireSignedAdhoc bool
	// deviceLocks maps deviceID → chan struct{} (capacity 1).
	// A non-blocking send acquires the slot; a receive releases it.
	deviceLocks  sync.Map
	pollInterval time.Duration
	logger       logging.Logger
	// runSink, when set, receives job-completion notifications so the run/job
	// tracking model can advance run status. Set once via SetRunCompletionSink
	// before Start; nil when no run manager is wired.
	runSink RunCompletionSink

	// actionAudit, when set, receives every steward action the expiry sweep
	// closes without a steward result (Issue #4625). Set once via
	// SetActionAuditSink or Config.ActionAudit before Start.
	actionAudit ActionAuditSink

	// grantManager, when set, creates and consumes per-execution relay grants
	// (Issue #1675). Set once via SetGrantManager before Start; nil = no grants.
	grantManager GrantManager

	// origins decides, before an entry that records a run origin is sent, whether
	// that origin is still live (Epic #6900). Set once via SetRunOriginChecker
	// before Start; without one such an entry is never sent.
	origins RunOriginChecker

	// lockdown, when set, tells the dispatcher whether a steward is locked down so
	// it can refuse before preparing a payload (Issue #5665). The control plane's
	// own gate remains the authority at send time.
	lockdown controlplaneInterfaces.LockdownChecker

	// lockMetaMu guards lockMetaMap for atomic check-and-delete in the cancel and
	// TTL-sweep paths. Separate from mu so neither sweep nor cancel blocks Stop.
	lockMetaMu  sync.Mutex
	lockMetaMap map[string]lockMetaEntry

	// defaultLockTTL is used when a lock's execution has zero Timeout.
	// Set to 10 × pollInterval in New — conservative, covering multi-minute scripts.
	defaultLockTTL time.Duration

	// lockGraceMultiplier is applied to exec.Timeout to compute the per-execution
	// lock TTL. Configurable via Config.LockGraceMultiplier; defaults to 2.
	lockGraceMultiplier float64

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// mu protects stopped. wg.Add must only be called when stopped is false
	// to prevent a race between external callbacks and wg.Wait in Stop.
	mu      sync.Mutex
	stopped bool
}

// RunCompletionSink is notified when a dispatched execution reaches a terminal
// state so the run/job tracking model can advance run status (Issue #1673). It
// also records when a tracked script job is sent and under which execution it is
// retried, and closes the jobs that will never report.
// It is implemented by *run.Manager. The dispatcher depends on this narrow
// interface rather than importing the run package directly.
type RunCompletionSink interface {
	RecordJobCompletion(ctx context.Context, runID, jobID, executionID string, failed bool) error
	// RecordJobResult records the terminal completion together with the captured
	// execution result (stdout/stderr/exit code) so `cfg steward exec` can surface
	// output (Issue #1995, root cause D).
	RecordJobResult(ctx context.Context, runID, jobID, executionID string, failed bool, output, stderr string, exitCode int) error

	// ClaimActionDispatch is the compare-and-set a steward action must win before
	// it is sent: pending → dispatched. claimed is false when the job is no longer
	// pending; status is then its current status ("dispatched" means the action
	// was already sent and must not be sent again) (Issue #4625).
	ClaimActionDispatch(ctx context.Context, runID, jobID string, at time.Time) (claimed bool, status string, err error)
	// RecordActionResult records a steward action's result code and advances the
	// job and run (Issue #4625).
	RecordActionResult(ctx context.Context, runID, jobID, executionID, resultCode string) error
	// RecordJobRefused records that the lockdown gate refused the job: it ends
	// with result code "refused" and the text "refused: locked down", not as a
	// steward failure (Issue #5665).
	RecordJobRefused(ctx context.Context, runID, jobID, executionID string) error
	// RecordJobLockedRunUnsupported records that the locked target's steward
	// version cannot run a library script while locked: the job ends with result
	// code "locked_run_unsupported" and nothing was sent.
	RecordJobLockedRunUnsupported(ctx context.Context, runID, jobID, executionID string) error
	// RecordJobLockedRunRefused records that a library script for a locked
	// target was not sent because it cannot reach a locked steward: code is
	// "locked_run_unsigned" (no person's signature over that run for that
	// steward) or "locked_run_dna_parameter" (a DNA-bound parameter).
	RecordJobLockedRunRefused(ctx context.Context, runID, jobID, executionID, code string) error
	// RecordJobRunSignatureExpired records that a person's run of a library
	// script was not sent to its target, locked or not, because the person's
	// signature over that run expired before it could be sent: the job ends
	// "expired" with the text that the signature expired and the run must be
	// started again.
	RecordJobRunSignatureExpired(ctx context.Context, runID, jobID, executionID string) error
	// RecordJobRunUnsupported records that a person's run of a library script was
	// not sent to a steward that is not locked because its version cannot verify
	// the person's run signature: the job ends "run_unsupported".
	RecordJobRunUnsupported(ctx context.Context, runID, jobID, executionID string) error
	// RecordJobNotDelivered records that a pinned library script was never sent
	// because it can never be prepared: the job ends failed with result code
	// "not_delivered" and reason as its stderr. It is for a first attempt only; a
	// retry of an idempotent run follows an attempt that ran and is recorded as a
	// plain failure.
	RecordJobNotDelivered(ctx context.Context, runID, jobID, executionID, reason string) error
	// RecordJobUnsupported records that the target steward's connection does not
	// handle the command type: the job ends with result code "unsupported" and
	// the controller-assigned "steward too old" text, and nothing was sent.
	RecordJobUnsupported(ctx context.Context, runID, jobID, executionID string) error
	// RecordJobRejected records that the steward refused the execute_script on
	// its receive path: the job ends failed with result code "rejected" and a
	// controller text that names reason, a code of the closed rejection set.
	RecordJobRejected(ctx context.Context, runID, jobID, executionID, reason string) error
	// ExpireActionJobs closes steward-action jobs that will never report — pending
	// past their TTL ("expired"), or dispatched but unreported past their bound
	// ("no_result") — and returns the jobs this caller closed. The transition is a
	// compare-and-set in the shared store, so across nodes each job is returned to
	// exactly one caller (Issue #4625).
	ExpireActionJobs(ctx context.Context, now time.Time) ([]ExpiredActionJob, error)
	// MarkScriptJobSent records that the command of a pending job is being handed
	// to its steward for the first time; the job stays pending. It is called
	// before every send of an execution that carries script.MetaJobSendTracked,
	// an error stops the send, and stamped reports whether this call set the
	// record.
	MarkScriptJobSent(ctx context.Context, runID, jobID string, at time.Time) (stamped bool, err error)
	// ClearScriptJobSent removes the record the MarkScriptJobSent call with the
	// same at set. It is called only when the send proved the command never left
	// the controller.
	ClearScriptJobSent(ctx context.Context, runID, jobID string, at time.Time) error
	// RecordJobAPIAccess records on a pending job that commandID, the command
	// about to be sent, leaves out the cfg API scope its script declares. An
	// error means the job does not record it, and the command must not be sent.
	RecordJobAPIAccess(ctx context.Context, runID, jobID, commandID string) error
	// RestoreJobAPIAccess undoes RecordJobAPIAccess for commandID, a command that
	// was never sent.
	RestoreJobAPIAccess(ctx context.Context, runID, jobID, commandID string) error
	// SettleJobAPIAccess decides, before a script's result is recorded on its
	// pending job, whether the result came from a command RecordJobAPIAccess
	// recorded: reportingCommandID is the command whose script reported it,
	// empty when the steward could not run the command.
	SettleJobAPIAccess(ctx context.Context, runID, jobID, reportingCommandID string) error
	// RecordJobRetry records on a pending job the execution id its retry was
	// queued under.
	RecordJobRetry(ctx context.Context, runID, jobID, executionID string) error
	// ExpireScriptJobs closes the tracked script jobs whose queue entry expired
	// ("expired" when there is no record of a send, "no_result" when sent), and
	// those whose entry ended without an outcome being recorded on the job. It
	// returns the jobs this caller closed, each to exactly one caller.
	ExpireScriptJobs(ctx context.Context, now time.Time) ([]ExpiredActionJob, error)
	// FinishRuns advances every unfinished run whose jobs have all ended but whose
	// status was not brought up to date when the last one did.
	FinishRuns(ctx context.Context, now time.Time) error
}

// ExpiredActionJob describes a steward action closed without a steward result.
type ExpiredActionJob = script.ExpiredActionJob

// LateResultIgnored describes a result that arrived for a job the run store
// already held in a terminal status. It carries identifiers and codes only: no
// script output and no stderr, since the result was not accepted.
type LateResultIgnored struct {
	RunID       string
	JobID       string
	ExecutionID string
	DeviceID    string
	TenantID    string
	CreatedBy   string
	// Kind is "script" or "steward_action".
	Kind string
	// RecordedStatus is the terminal status the job row holds.
	RecordedStatus string
	// ReportedStatus is the outcome the late result reported: completed or failed.
	ReportedStatus string
	// ReportedExitCode is the exit code the late result reported.
	ReportedExitCode int
	// ReportedResultCode is the steward-action result code; empty for scripts.
	ReportedResultCode string
	At                 time.Time
}

// ActionAuditSink is the dispatcher's narrow handle on the audit log. The expiry
// sweep passes it every action it closed as "expired" (never delivered) or
// "no_result" (sent, never reported) so neither outcome disappears (Issue #4625).
type ActionAuditSink interface {
	RecordActionExpired(ctx context.Context, job ExpiredActionJob)
	// RecordActionCompleted records a steward action that reported a result. The
	// job carries the result code the run store recorded (Issue #4628).
	RecordActionCompleted(ctx context.Context, job ExpiredActionJob)
	// RecordLateResultIgnored records a result that arrived after the job was
	// already terminal (for instance cancelled while dispatched, so the work may
	// have run). The job row stays unchanged; this keeps the audit trail honest.
	RecordLateResultIgnored(ctx context.Context, late LateResultIgnored)
}

// GrantManager creates and consumes per-execution relay grants (Issue #1675).
// It is implemented by *run.Manager.
type GrantManager interface {
	// CreateGrant records a JIT relay grant at dispatch time. origin is the origin
	// of the run the execution belongs to (the zero origin when it records none);
	// the relay refuses a grant whose origin is not known or no longer live.
	CreateGrant(deviceID, tenantID, executionID string, scope []string, ttl time.Duration, origin business.RunOrigin) error
	// EndGrant ends the grant of the execution held by the device for good: a
	// later CreateGrant never revives it. It never ends another device's grant.
	EndGrant(deviceID, executionID string) error
	// EndGrantAfterFailedSend ends a valid grant of the execution held by the
	// device because its command was not sent; the CreateGrant of the re-send
	// may revive it, never past the script timeout cap from its first creation.
	EndGrantAfterFailedSend(deviceID, executionID string) error
}

// RunOriginChecker decides whether the origin of a run is still live in the run
// tenant (Epic #6900): "" when it is, else the reason it is not (a closed code that
// names no tenant). An error means it could not be decided. The controller's API
// server implements it with the liveness part of the one start check.
type RunOriginChecker interface {
	RunOriginLive(ctx context.Context, origin business.RunOrigin, tenantID string) (reason string, err error)
}

// RunOriginReasonUnknown is the reason an entry whose stored origin cannot be read is
// refused: an origin that is not known is never live.
const RunOriginReasonUnknown = "origin_unknown"

// Config holds Dispatcher configuration.
// TermSource provides the current fencing term for outbound commands.
type TermSource interface {
	GetTerm() uint64
}

type Config struct {
	Queue        *script.ExecutionQueue
	ControlPlane controlplaneInterfaces.ControlPlaneProvider
	// Signer signs each CommandExecuteScript before transmission.
	// When nil commands are sent without a signature (unsecured/transitional mode).
	// Should be set to the same signer used by the command publisher so all
	// controller-issued commands carry consistent signatures.
	Signer signature.Signer
	// SignerChains attaches the signer certificate chain to each signed command so
	// a locked-down steward can verify it. Nil sends commands without a chain.
	SignerChains *signerchain.SignerChainBuilder
	// RequireSignedAdhoc makes a signer mandatory and prevents unsigned
	// execute_script delivery. Public-beta deployments must set this true.
	RequireSignedAdhoc bool
	// IsLocallyConnected reports whether a steward's control-plane session is
	// held by this node. When set, the dispatcher only dispatches to locally
	// connected stewards: with a cluster-shared execution queue (Issue #4528)
	// every node sees every device's work, and the node holding the session is
	// the one that must deliver it and receive its result. Nil dispatches to
	// every device in the queue (single-node behaviour).
	IsLocallyConnected func(stewardID string) bool
	// TermSource stamps the current fencing term onto every execute_script
	// command, as the command publisher does for all other commands (#3390).
	// Stewards that have seen a stamped command reject term 0 (ADR-029
	// Decision 6), so a cluster without it can never run ad-hoc scripts
	// (Issue #4510). Nil sends term 0 (single-server behaviour).
	TermSource TermSource
	// SigningVersions chooses the signing payload version from the target
	// steward's connection: v1 for a floor-profile steward, v2 for every other.
	// Optional: nil signs every command over v2.
	SigningVersions controlplaneTypes.SigningVersionSource
	// Lockdown is the lockdown predicate. Optional: when nil the dispatcher does
	// not pre-check, and the control-plane gate alone decides at send time.
	Lockdown controlplaneInterfaces.LockdownChecker
	// ActionAudit receives each steward action the expiry sweep closes without a
	// result. Optional: when nil the closure is still logged and recorded on the
	// job, but not written to the audit log.
	ActionAudit ActionAuditSink
	// PollInterval is how often the background loop polls all devices.
	// Defaults to 30 s when zero.
	PollInterval time.Duration
	// LockGraceMultiplier is applied to each execution's Timeout to compute the
	// per-device lock TTL for the sweep. Defaults to 2 (100% grace headroom above
	// the declared script timeout). When the execution has no declared Timeout,
	// 10 × PollInterval is used instead. Configurable mainly for tests.
	LockGraceMultiplier float64
	Logger              logging.Logger
}

// New creates a new Dispatcher. Call Start to begin operation.
func New(cfg *Config) (*Dispatcher, error) {
	if cfg.Queue == nil {
		return nil, fmt.Errorf("execution queue is required")
	}
	if cfg.ControlPlane == nil {
		return nil, fmt.Errorf("control plane provider is required")
	}
	if cfg.Logger == nil {
		return nil, fmt.Errorf("logger is required")
	}
	if cfg.RequireSignedAdhoc && cfg.Signer == nil {
		return nil, fmt.Errorf("signed ad-hoc execution requires a command signer")
	}

	interval := cfg.PollInterval
	if interval == 0 {
		interval = defaultPollInterval
	}

	graceMultiplier := cfg.LockGraceMultiplier
	if graceMultiplier == 0 {
		graceMultiplier = defaultLockGraceMultiplier
	}

	ctx, cancel := context.WithCancel(context.Background())

	return &Dispatcher{
		queue:               cfg.Queue,
		controlPlane:        cfg.ControlPlane,
		signer:              cfg.Signer,
		signerChains:        cfg.SignerChains,
		isLocallyConnected:  cfg.IsLocallyConnected,
		termSource:          cfg.TermSource,
		signingVersions:     cfg.SigningVersions,
		requireSignedAdhoc:  cfg.RequireSignedAdhoc,
		actionAudit:         cfg.ActionAudit,
		lockdown:            cfg.Lockdown,
		pollInterval:        interval,
		logger:              cfg.Logger,
		lockMetaMap:         make(map[string]lockMetaEntry),
		defaultLockTTL:      10 * interval,
		lockGraceMultiplier: graceMultiplier,
		ctx:                 ctx,
		cancel:              cancel,
	}, nil
}

// SetRunCompletionSink wires the run/job tracking sink that receives a
// notification when a dispatched execution completes. It must be called before
// Start so the field is published before the event subscription begins.
func (d *Dispatcher) SetRunCompletionSink(sink RunCompletionSink) {
	d.runSink = sink
}

// SetActionAuditSink wires the audit handle that records steward actions closed
// without a result (Issue #4625). Must be called before Start.
func (d *Dispatcher) SetActionAuditSink(sink ActionAuditSink) {
	d.actionAudit = sink
}

// SetGrantManager wires the grant manager for zero-trust script API access
// (Issue #1675). Must be called before Start.
func (d *Dispatcher) SetGrantManager(gm GrantManager) {
	d.grantManager = gm
}

// SetRunOriginChecker binds the check that decides, at each dispatch, whether the
// origin of the run an entry belongs to is still live (Epic #6900). Call before Start.
func (d *Dispatcher) SetRunOriginChecker(c RunOriginChecker) {
	d.origins = c
}

// admitScript applies, before an execute_script is prepared, the origin check
// (admitOrigin) and then the lockdown gate (applyScriptLockdown).
func (d *Dispatcher) admitScript(ctx context.Context, deviceID string, exec *script.QueuedExecution) (admitted *script.QueuedExecution, locked, ok bool) {
	if !d.admitOrigin(ctx, deviceID, exec) {
		return nil, false, false
	}
	return d.applyScriptLockdown(ctx, deviceID, exec)
}

// admitOrigin decides, before anything is prepared or sent, whether an entry that
// records a run origin may be sent now: its origin is read fresh on every dispatch
// (no cache). It reports true for an entry that records no origin (an inline command,
// an entry queued before origins were recorded) and for a live one. A revoked origin
// (or one that cannot be read) ends the entry: it is cancelled with the reason, its
// tracked job records why it was not delivered, and the device slot is freed. When the
// decision cannot be made (no checker, a store read error) nothing is sent: the slot
// is freed and the dispatched entry is left for maintenance to re-queue.
func (d *Dispatcher) admitOrigin(ctx context.Context, deviceID string, exec *script.QueuedExecution) bool {
	reason, err := d.originDecision(ctx, exec)
	if err != nil {
		d.logger.Warn("Execution not sent: its run origin could not be checked",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
			"error", logging.SanitizeLogValue(err.Error()))
		d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
		return false
	}
	if reason == "" {
		return true
	}
	d.endRevoked(ctx, deviceID, exec, reason)
	d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
	return false
}

// originDecision decides whether the run origin exec records is live now: "" when it
// is or exec records none, else the reason it is not (RunOriginReasonUnknown for a
// stored origin that cannot be read). An error means it could not be decided.
func (d *Dispatcher) originDecision(ctx context.Context, exec *script.QueuedExecution) (string, error) {
	origin, recorded := exec.RunOrigin()
	switch {
	case !recorded:
		return "", nil
	case !origin.Known():
		return RunOriginReasonUnknown, nil
	case d.origins == nil:
		return "", errors.New("run origin check is not wired")
	}
	tenantID, _ := exec.Metadata["tenant_id"].(string)
	return d.origins.RunOriginLive(ctx, origin, tenantID)
}

// endRevoked ends an execution whose run origin is no longer live, before it was
// sent: the entry is cancelled with a generic reason (the specific code is logged
// only), and its tracked job records that it was not delivered.
func (d *Dispatcher) endRevoked(ctx context.Context, deviceID string, exec *script.QueuedExecution, reason string) {
	d.logger.Warn("Execution cancelled before it was sent: its run origin is no longer live",
		"event", "execution_origin_revoked",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
		"reason", logging.SanitizeLogValue(reason))
	if d.queue.CancelWithReason(deviceID, exec, script.ReasonOriginRevoked) {
		d.recordNotDelivered(ctx, exec, script.ReasonOriginRevoked)
	}
}

// errOriginRevoked reports that the run origin of an execution was revoked between
// its admission and its send; the execution is not sent and is ended.
type errOriginRevoked struct{ reason string }

func (e *errOriginRevoked) Error() string { return "run origin revoked before the send: " + e.reason }

// recheckOrigin decides the origin again right before the command is sent, after its
// grant was created, so a revocation that lands during preparation is never sent. A
// revoked origin ends the grant for good; one that cannot be decided ends it as not
// sent (the next send may revive it).
func (d *Dispatcher) recheckOrigin(ctx context.Context, deviceID string, exec *script.QueuedExecution, grantCreated bool) error {
	reason, err := d.originDecision(ctx, exec)
	if err == nil && reason == "" {
		return nil
	}
	how := grantEndFinal
	if err != nil {
		how = grantEndSendFailed
	} else {
		err = &errOriginRevoked{reason: reason}
	}
	if grantCreated {
		d.endGrant(deviceID, exec.ExecutionID, how)
	}
	return err
}

// Start begins the polling loop and subscribes to script terminal events.
// It subscribes to both EventScriptCompleted (success/non-zero exit) and
// EventCommandFailed (executor error before a result is produced) so a failed
// execution still records a terminal completion and releases the device lock
// (Issue #1995, root cause C).
func (d *Dispatcher) Start(ctx context.Context) error {
	filter := &controlplaneTypes.EventFilter{
		EventTypes: []controlplaneTypes.EventType{
			controlplaneTypes.EventScriptCompleted,
			controlplaneTypes.EventCommandFailed,
		},
	}
	if err := d.controlPlane.SubscribeEvents(ctx, filter, d.handleCompletionEvent); err != nil {
		return fmt.Errorf("dispatcher: subscribe events: %w", err)
	}

	// Drain any executions queued before Start was called. Running this
	// synchronously before the goroutine starts ensures callers that queue
	// executions after Start returns never race with the startup dispatch.
	d.dispatchAll(d.ctx)

	d.wg.Add(1)
	go d.pollLoop()

	d.logger.Info("Job dispatcher started", "poll_interval", d.pollInterval)
	return nil
}

// Stop cancels the polling loop and waits for in-flight goroutines to exit.
func (d *Dispatcher) Stop() {
	d.cancel()
	// Mark as stopped under lock so concurrent external callers (OnHeartbeat,
	// handleCompletionEvent) see the flag before wg.Wait returns and wg reaches 0.
	d.mu.Lock()
	d.stopped = true
	d.mu.Unlock()
	d.wg.Wait()
	d.logger.Info("Job dispatcher stopped")
}

// tryAdd calls wg.Add(1) only if the dispatcher has not yet been stopped.
// Returns false if Stop has already been called — caller must not launch a goroutine.
func (d *Dispatcher) tryAdd() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return false
	}
	d.wg.Add(1)
	return true
}

// OnHeartbeat is called by the heartbeat service on every received heartbeat.
// It dispatches pending jobs for the given device without waiting for the poll cycle.
func (d *Dispatcher) OnHeartbeat(stewardID string) {
	if !d.tryAdd() {
		return
	}
	go func() {
		defer d.wg.Done()
		d.dispatchForDevice(d.ctx, stewardID)
	}()
}

// lockForDevice returns (or creates) the capacity-1 channel for deviceID.
func (d *Dispatcher) lockForDevice(deviceID string) chan struct{} {
	val, _ := d.deviceLocks.LoadOrStore(deviceID, make(chan struct{}, 1))
	return val.(chan struct{})
}

// tryAcquireDevice attempts a non-blocking send on the device's channel.
// Returns true if the lock was acquired, false if another dispatch is in-flight.
// On acquisition, a lockMetaEntry is recorded with the current time so the TTL
// sweep can detect wedged locks. The executionID is filled in later via
// setLockExecution once the dequeued execution is known.
func (d *Dispatcher) tryAcquireDevice(deviceID string) bool {
	ch := d.lockForDevice(deviceID)
	select {
	case ch <- struct{}{}:
		d.lockMetaMu.Lock()
		d.lockMetaMap[deviceID] = lockMetaEntry{acquiredAt: time.Now()}
		d.lockMetaMu.Unlock()
		return true
	default:
		return false
	}
}

// setLockExecution updates the lock metadata for deviceID with the in-flight
// executionID and its computed TTL. Called immediately after DequeueForDevice
// returns the execution so the cancel and TTL-sweep paths can match by ID.
func (d *Dispatcher) setLockExecution(deviceID, executionID string, timeout time.Duration) {
	ttl := time.Duration(0)
	if timeout > 0 {
		ttl = time.Duration(float64(timeout) * d.lockGraceMultiplier)
	}
	d.setLockExecutionTTL(deviceID, executionID, ttl)
}

// setLockExecutionTTL is setLockExecution with an explicit lock TTL (zero keeps
// the default). A steward action's lock lives exactly as long as its timeout, with
// no grace multiplier: the expiry sweep closes the job at that bound, so the
// device slot must be free by then (Issue #4625).
func (d *Dispatcher) setLockExecutionTTL(deviceID, executionID string, ttl time.Duration) {
	d.lockMetaMu.Lock()
	defer d.lockMetaMu.Unlock()
	entry, ok := d.lockMetaMap[deviceID]
	if !ok {
		return
	}
	entry.executionID = executionID
	if ttl > 0 {
		entry.lockTTL = ttl
	}
	d.lockMetaMap[deviceID] = entry
}

// setLockCommand records the ID of the execute_script command sent for
// executionID, while that execution still holds deviceID's slot. It is set
// before the command is handed to the control plane, because the steward's
// refusal can arrive before SendCommand returns. It reports false when executionID
// does not hold the slot any more: a cancel or a sweep freed it while the command
// was prepared, another execution may have it, and the command must not be sent.
func (d *Dispatcher) setLockCommand(deviceID, executionID, commandID string) bool {
	d.lockMetaMu.Lock()
	defer d.lockMetaMu.Unlock()
	entry, ok := d.lockMetaMap[deviceID]
	if !ok || entry.executionID != executionID {
		return false
	}
	entry.commandID = commandID
	d.lockMetaMap[deviceID] = entry
	return true
}

// holdsDevice reports whether executionID still holds deviceID's slot.
func (d *Dispatcher) holdsDevice(deviceID, executionID string) bool {
	d.lockMetaMu.Lock()
	defer d.lockMetaMu.Unlock()
	return d.lockMetaMap[deviceID].executionID == executionID
}

// claimRejectedCommand returns the execution that holds stewardID's slot when
// its execute_script command is commandID, and clears the command ID so that
// only one refusal of a command ends its execution. stewardID is the
// authenticated identity of the steward that refused, so a steward can match
// only its own held execution.
func (d *Dispatcher) claimRejectedCommand(stewardID, commandID string) (executionID string, ok bool) {
	if stewardID == "" || commandID == "" {
		return "", false
	}
	d.lockMetaMu.Lock()
	defer d.lockMetaMu.Unlock()
	entry, held := d.lockMetaMap[stewardID]
	if !held || entry.executionID == "" || entry.commandID != commandID {
		return "", false
	}
	entry.commandID = ""
	d.lockMetaMap[stewardID] = entry
	return entry.executionID, true
}

// HandleUnrecordedRejection ends the execution whose execute_script stewardID
// refused on its receive path. The command recorder calls it for a refusal of a
// command that has no delivery record; reason is a code of the closed rejection
// set. It reports false, and changes nothing, when commandID is not the command
// of the execution holding stewardID's slot.
//
// On a match the execution is never sent again: its queue entry is cancelled
// first, then its job ends "rejected" and the device slot is freed, which starts
// the device's next queued execution. If the queue store fails to cancel the
// entry, its relay grant is ended as not sent and the job and the slot are left
// as they are: the TTL sweep frees the slot, the entry is sent again under a new
// command ID, and that command's refusal is handled the same way.
func (d *Dispatcher) HandleUnrecordedRejection(ctx context.Context, stewardID, commandID, reason string) bool {
	executionID, ok := d.claimRejectedCommand(stewardID, commandID)
	if !ok {
		return false
	}
	m := d.captureCompletionMeta(stewardID, executionID)
	d.logger.Warn("Steward rejected execute_script; ending its execution",
		"device_id", logging.SanitizeLogValue(stewardID),
		"execution_id", logging.SanitizeLogValue(executionID),
		"reason", logging.SanitizeLogValue(reason))
	if err := d.queue.CancelExecution(stewardID, executionID); err != nil &&
		!errors.Is(err, business.ErrExecutionQueueEntryNotFound) {
		d.logger.Warn("Failed to remove rejected execution from the queue; its lock is left to the TTL sweep",
			"device_id", logging.SanitizeLogValue(stewardID),
			"execution_id", logging.SanitizeLogValue(executionID),
			"error", logging.SanitizeLogValue(err.Error()))
		// The refused command did not run: end its relay grant as not sent, so
		// no credential stays live and a re-send revives it.
		d.endGrant(stewardID, executionID, grantEndSendFailed)
		return true
	}
	d.recordRejected(ctx, executionID, reason, m)
	d.finishCompletion(executionID, stewardID)
	return true
}

// recordRejected ends the job of a rejected execution when a run tracks it. A
// job that is already terminal (for example of a cancelled run) is left as it is.
func (d *Dispatcher) recordRejected(ctx context.Context, executionID, reason string, m completionMeta) {
	if d.runSink == nil || m.runID == "" || m.jobID == "" {
		return
	}
	err := d.runSink.RecordJobRejected(ctx, m.runID, m.jobID, executionID, reason)
	switch {
	case err == nil:
	case errors.Is(err, script.ErrJobAlreadyTerminal):
		d.logger.Info("Not recording rejected execution: its job is already terminal",
			"execution_id", logging.SanitizeLogValue(executionID),
			"job_id", logging.SanitizeLogValue(m.jobID))
	default:
		d.logger.Warn("Failed to record rejected job",
			"execution_id", logging.SanitizeLogValue(executionID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

func operatorPrincipalOf(exec *script.QueuedExecution) string {
	if exec == nil {
		return ""
	}
	principal, _ := exec.Metadata[script.MetaOperatorPrincipal].(string)
	return principal
}

// libraryRunPrincipalOK reports whether a library-script entry's operator principal
// may be honoured: only a workflow script step's entry of the script's own
// script-run workflow (workflow_name script-run-<ScriptRef>) with a step-scoped pin.
// An entry queued by the removed direct-run route before an upgrade, or by an older
// node during a rolling upgrade, fails this and never arrives operator-origin.
func libraryRunPrincipalOK(exec *script.QueuedExecution) bool {
	name, _ := exec.Metadata["workflow_name"].(string)
	scope, _ := exec.Metadata[script.MetaPinAPIScope].(string)
	return exec.ScriptRef != "" && name == workflow.ScriptRunWorkflowName(exec.ScriptRef) && scope == "step"
}

// withExecutionOrigin stamps ctx with the operator-origin marker when exec records
// an operator principal: an inline command or steward action an operator started,
// or a library script entry that is a person's run now of the script's own
// script-run workflow (libraryRunPrincipalOK). It returns ctx unchanged otherwise.
// It is the dispatcher's only operator-origin path: a relay_response never carries
// the marker, so a locked-down steward gets no controller API answer.
func (d *Dispatcher) withExecutionOrigin(ctx context.Context, exec *script.QueuedExecution) context.Context {
	principal := operatorPrincipalOf(exec)
	if principal == "" || exec.ScriptRef != "" && !libraryRunPrincipalOK(exec) {
		return ctx
	}
	return commands.NewOperatorOrigin(ctx, principal)
}

// statusUnavailableReason is the failure reason of a steward action whose
// steward's lockdown status could not be established.
const statusUnavailableReason = "steward lockdown status unavailable"

// isLockedDown reports whether the steward is locked down. A non-nil err means
// the status could not be established and the caller must send nothing. With no
// predicate configured it is (false, nil) and the control-plane gate decides alone.
func (d *Dispatcher) isLockedDown(ctx context.Context, deviceID string) (locked bool, err error) {
	if d.lockdown == nil {
		return false, nil
	}
	locked, err = d.lockdown.IsLockedDown(ctx, deviceID)
	if err != nil {
		return false, err
	}
	return locked, nil
}

// logStatusUnavailable records that an execution was not sent because the
// steward's lockdown status could not be established.
func (d *Dispatcher) logStatusUnavailable(deviceID string, exec *script.QueuedExecution, err error) {
	d.logger.Warn("Execution not sent: lockdown status unavailable",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
		"error", logging.SanitizeLogValue(err.Error()))
}

// mayReachLockedSteward reports whether a command of cmdType, sent on ctx, may be
// delivered to a locked-down steward: the type is on the operator allow-list and
// ctx carries the operator-origin marker.
func (d *Dispatcher) mayReachLockedSteward(ctx context.Context, cmdType controlplaneTypes.CommandType) bool {
	if controlplaneInterfaces.CommandLockdownPolicy[cmdType] != controlplaneInterfaces.LockdownOperatorOnly {
		return false
	}
	_, ok := controlplaneInterfaces.OperatorOriginFrom(ctx)
	return ok
}

// refuseLockedDown ends an execution the lockdown gate refused. It is a refusal,
// not a failure to retry: the job records "refused: locked down", the queue entry
// is removed so it is not re-queued, and the device slot is freed.
func (d *Dispatcher) refuseLockedDown(ctx context.Context, deviceID string, exec *script.QueuedExecution) {
	d.logger.Warn("Execution refused: steward is locked down",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID))
	d.endRefused(ctx, deviceID, exec, "refused", RunCompletionSink.RecordJobRefused)
}

// refuseUnsupported ends a steward action the target's connection cannot handle,
// before it is signed or sent. It is a refusal by the controller, not a failure
// to retry: the job records result code "unsupported" ("steward too old"), the
// queue entry is removed so it is not re-queued, and the device slot is freed.
func (d *Dispatcher) refuseUnsupported(ctx context.Context, deviceID string, exec *script.QueuedExecution) {
	d.logger.Warn("Execution refused: steward does not support this command type",
		"event", "command_not_sent_peer_unsupported",
		"command_type", string(controlplaneTypes.CommandStewardAction),
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID))
	d.endRefused(ctx, deviceID, exec, "unsupported", RunCompletionSink.RecordJobUnsupported)
}

// endRefused closes an execution the controller refused to send: record writes
// the job's outcome (when the entry is tracked by a run), any relay grant an
// earlier send of the execution left live is ended for good, the queue entry is
// removed, and the device slot is freed. outcome names the refusal in the logs.
func (d *Dispatcher) endRefused(ctx context.Context, deviceID string, exec *script.QueuedExecution, outcome string,
	record func(sink RunCompletionSink, ctx context.Context, runID, jobID, executionID string) error) {
	runID, _ := exec.Metadata["workflow_run_id"].(string)
	jobID, _ := exec.Metadata["job_id"].(string)
	if d.runSink != nil && runID != "" && jobID != "" {
		if err := record(d.runSink, ctx, runID, jobID, exec.ExecutionID); err != nil {
			d.logger.Warn("Failed to record "+outcome+" job",
				"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	d.endGrant(deviceID, exec.ExecutionID, grantEndFinal)
	if err := d.queue.CancelExecution(deviceID, exec.ExecutionID); err != nil {
		d.logger.Warn("Failed to remove "+outcome+" execution from the queue",
			"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
	d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
}

// abortScriptPrepare handles a failed PrepareExecutionForDevice. Only a failure
// known to be permanent ends the execution (script.PrepareFailure): a pinned
// version that is missing, changed or damaged, or a script that definitely
// requires an API scope the execution may not carry. Every other failure, an
// unpinned execution and a failed run guard (which the queue has already
// cancelled) only free the device slot and leave the entry for the queue.
//
// Ending removes the queue entry first. Only when it is gone does the job record
// say it was not delivered, so a record never claims what a later re-queue could
// contradict. If the entry cannot be removed, the job is left untouched and the
// next cycle tries again.
func (d *Dispatcher) abortScriptPrepare(ctx context.Context, deviceID string, exec *script.QueuedExecution, err error) {
	reason, final := script.PrepareFailure(err)
	if !exec.Pinned() || !final || errors.Is(err, script.ErrGuardFailed) {
		d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
		return
	}
	if d.removeUndeliverable(deviceID, exec) {
		d.recordNotDelivered(ctx, exec, reason)
	}
	d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
}

// removeUndeliverable cancels the queue entry. An entry that is already gone
// counts as removed; any other failure is logged and reported as not removed.
func (d *Dispatcher) removeUndeliverable(deviceID string, exec *script.QueuedExecution) bool {
	err := d.queue.CancelExecution(deviceID, exec.ExecutionID)
	if err == nil || errors.Is(err, business.ErrExecutionQueueEntryNotFound) {
		return true
	}
	d.logger.Warn("Failed to remove undeliverable execution from the queue; it will be tried again",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
		"error", logging.SanitizeLogValue(err.Error()))
	return false
}

// recordNotDelivered ends the job of a removed execution. A first attempt records
// result code "not_delivered". The retry of an idempotent run (retry_count > 0)
// follows an attempt that did run on the device, so it records a plain failure
// whose text says so. A job that is already terminal (for example a cancelled
// run) is an expected outcome.
func (d *Dispatcher) recordNotDelivered(ctx context.Context, exec *script.QueuedExecution, reason string) {
	runID, _ := exec.Metadata["workflow_run_id"].(string)
	jobID, _ := exec.Metadata["job_id"].(string)
	if d.runSink == nil || runID == "" || jobID == "" {
		return
	}
	var err error
	if metaInt(exec.Metadata["retry_count"]) > 0 {
		err = d.runSink.RecordJobResult(ctx, runID, jobID, exec.ExecutionID, true, "", script.RetryNotDeliveredText(reason), 1)
	} else {
		err = d.runSink.RecordJobNotDelivered(ctx, runID, jobID, exec.ExecutionID, reason)
	}
	switch {
	case err == nil:
	case errors.Is(err, script.ErrJobAlreadyTerminal):
		d.logger.Info("Not recording undelivered execution: its job is already terminal",
			"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
			"job_id", logging.SanitizeLogValue(jobID))
	default:
		d.logger.Warn("Failed to record undelivered job",
			"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// servesDevice reports whether this node dispatches to deviceID: with a shared
// queue only the node holding the steward's session does (Issue #4528).
func (d *Dispatcher) servesDevice(deviceID string) bool {
	return d.isLocallyConnected == nil || d.isLocallyConnected(deviceID)
}

// refusesLockedDown reports whether the lockdown gate refuses a command of
// cmdType, sent on ctx, to deviceID: the steward is locked down and the command
// may not reach a locked steward. A non-nil err means the lockdown status could
// not be established and nothing may be sent.
func (d *Dispatcher) refusesLockedDown(ctx context.Context, deviceID string, cmdType controlplaneTypes.CommandType) (refused bool, err error) {
	locked, err := d.isLockedDown(ctx, deviceID)
	if err != nil {
		return false, err
	}
	return locked && !d.mayReachLockedSteward(ctx, cmdType), nil
}

// applyScriptLockdown applies the lockdown gate to an execute_script dispatch
// before its payload is prepared. For an unlocked steward exec is returned
// unchanged, once a person's run of a library script is admitted for it
// (admitUnlockedPersonRun). For a locked steward an operator-origin execution is returned as a
// copy that carries no controller-resolved environment, and locked is true so the
// send gives it no API access (withholdAPIScope); a library script additionally
// needs a steward that can run one while locked (admitLockedLibraryRun); anything
// else is refused and ok is false. When the lockdown status cannot be
// established nothing is prepared or sent, the device slot is freed, ok is false
// and the dispatched entry is left for background maintenance to re-queue.
func (d *Dispatcher) applyScriptLockdown(ctx context.Context, deviceID string, exec *script.QueuedExecution) (admitted *script.QueuedExecution, locked, ok bool) {
	locked, err := d.isLockedDown(ctx, deviceID)
	if err != nil {
		d.skipScriptStatusUnavailable(deviceID, exec, err)
		return nil, false, false
	}
	if !locked {
		return exec, false, d.admitUnlockedPersonRun(ctx, deviceID, exec)
	}
	if !d.mayReachLockedSteward(ctx, controlplaneTypes.CommandExecuteScript) {
		d.refuseLockedDown(ctx, deviceID, exec)
		return nil, false, false
	}
	if !d.admitLockedLibraryRun(ctx, deviceID, exec) {
		return nil, false, false
	}
	stripped := *exec
	stripped.Environment = nil
	return &stripped, true, true
}

// lockedLibraryRunSource answers whether a steward's connection declares a named
// feature. The signing version source the controller wires
// (commands.CapabilityResolver) implements it.
type lockedLibraryRunSource interface {
	SupportsFeature(ctx context.Context, stewardID, feature string) (bool, error)
}

// errNoCapabilitySource reports that no capability source is wired.
var errNoCapabilitySource = errors.New("steward capability source is not wired")

// admitLockedLibraryRun decides whether a library script admitted for a locked
// steward may be sent: a steward version that does not declare
// FeatureLockedLibraryRun refuses it on receipt, so its job is ended here instead
// and named as too old (endLockedRunUnsupported). The decision is made only from
// a settled connection (declared, or floor once its grace period ended). When the
// capabilities cannot be read, including a connection still pending when the
// source's settle wait ends, nothing is sent, the device slot is freed and the
// entry is left dispatched for background maintenance to re-queue. A steward that
// can run one is sent it only with a person's signature over that run
// (admitPersonRunSignature). An inline command is always admitted.
func (d *Dispatcher) admitLockedLibraryRun(ctx context.Context, deviceID string, exec *script.QueuedExecution) bool {
	if !d.lockedLibraryRunSupported(ctx, deviceID, exec) {
		return false
	}
	return exec.ScriptRef == "" || d.admitPersonRunSignature(ctx, deviceID, exec)
}

// Controller job codes and texts of a library script not sent to a locked
// steward (run.ResultCodeLockedRunUnsigned, run.ResultCodeLockedRunDNAParameter).
const (
	lockedRunUnsignedCode     = "locked_run_unsigned"
	lockedRunDNAParameterCode = "locked_run_dna_parameter"
	lockedRunUnsignedText     = "a locked steward runs a library script only when the person who runs it signs that run"
	lockedRunDNAParameterText = "a DNA-bound parameter cannot be signed for a locked steward"
	// runUnsupportedCode is run.ResultCodeRunUnsupported.
	runUnsupportedCode = "run_unsupported"
)

// lockedRunRecord records how a library script that cannot reach its locked
// steward ended, for a first attempt.
type lockedRunRecord func(sink RunCompletionSink, ctx context.Context, runID, jobID, executionID string) error

// lockedRunRefused records code through RecordJobLockedRunRefused.
func lockedRunRefused(code string) lockedRunRecord {
	return func(sink RunCompletionSink, ctx context.Context, runID, jobID, executionID string) error {
		return sink.RecordJobLockedRunRefused(ctx, runID, jobID, executionID, code)
	}
}

// admitPersonRunSignature decides whether a library script for a locked steward
// that can run one carries what that steward needs to run it (Epic #6900): a
// person's signature over that run (script.MetaPersonRunSignature) whose signed
// targets name this steward, with the steward's roster manifest for a WebAuthn
// proof, over a script version that declares no DNA-bound parameter, and not yet
// expired. Otherwise nothing is sent and the job ends with the controller's code:
// "locked_run_dna_parameter" for a DNA-bound parameter, "expired" when the
// signature expired (endExpiredPersonRun: the steward would refuse it; the person
// starts the run again), "locked_run_unsigned" for everything else.
func (d *Dispatcher) admitPersonRunSignature(ctx context.Context, deviceID string, exec *script.QueuedExecution) bool {
	sig, ok := exec.PersonRunSignature()
	switch {
	case ok && sig.DNABound:
		d.endLockedRun(ctx, deviceID, exec, lockedRunDNAParameterCode, lockedRunDNAParameterText, lockedRunRefused(lockedRunDNAParameterCode))
		return false
	case !ok || !slices.Contains(sig.Targets, deviceID) || (sig.IsWebAuthn() && sig.WebAuthnManifest == ""):
		d.endLockedRun(ctx, deviceID, exec, lockedRunUnsignedCode, lockedRunUnsignedText, lockedRunRefused(lockedRunUnsignedCode))
		return false
	case !time.Now().Before(sig.ExpiresAt):
		d.endExpiredPersonRun(ctx, deviceID, exec)
		return false
	}
	return true
}

// endExpiredPersonRun ends a person's run of a library script whose signature
// expired before the run reached its steward, locked or not: nothing is sent and
// the job ends "expired" with run.RunSignatureExpiredDetail. It is not a
// locked-steward refusal. Only an entry that carries the signature gets here, and
// a retry never does (a person's run is never re-queued), so there is no retry
// text.
func (d *Dispatcher) endExpiredPersonRun(ctx context.Context, deviceID string, exec *script.QueuedExecution) {
	d.logger.Warn("Execution not sent: the person's run signature expired before it reached the steward",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID))
	d.endRefused(ctx, deviceID, exec, "signature expired", RunCompletionSink.RecordJobRunSignatureExpired)
}

// isPersonRun reports whether exec is a person's run now of a library script, or a
// copy of one: it records a person's run signature (readable or not), or an
// operator principal the dispatcher honours for a library script
// (libraryRunPrincipalOK), which script.QueuedExecution.RetryCopy keeps when it
// drops the signature. Such an entry is never re-queued and is sent only with a
// readable signature.
func isPersonRun(exec *script.QueuedExecution) bool {
	if exec == nil || exec.ScriptRef == "" {
		return false
	}
	if _, recorded := exec.Metadata[script.MetaPersonRunSignature]; recorded {
		return true
	}
	return operatorPrincipalOf(exec) != "" && libraryRunPrincipalOK(exec)
}

// refuseUnsignedPersonRun ends a person's run (isPersonRun) whose entry carries no
// readable signature, such as a retry copy: it is never sent as an unsigned run.
// The entry is removed first; only then does the job record say it was not
// delivered (script.ReasonPersonRunUnsigned; a retry's text says an earlier
// attempt ran).
func (d *Dispatcher) refuseUnsignedPersonRun(ctx context.Context, deviceID string, exec *script.QueuedExecution) {
	d.logger.Warn("Execution not sent: a person's run carries no readable signature of that person",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID))
	if d.removeUndeliverable(deviceID, exec) {
		d.endGrant(deviceID, exec.ExecutionID, grantEndFinal)
		d.recordNotDelivered(ctx, exec, script.ReasonPersonRunUnsigned)
	}
	d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
}

// lockedLibraryRunSupported reports whether the locked steward can run exec while
// locked: always for an inline command; for a library script only when its
// settled connection declares FeatureLockedLibraryRun.
func (d *Dispatcher) lockedLibraryRunSupported(ctx context.Context, deviceID string, exec *script.QueuedExecution) bool {
	if exec.ScriptRef == "" {
		return true
	}
	return d.stewardDeclares(ctx, deviceID, exec, controlplaneTypes.FeatureLockedLibraryRun, d.endLockedRunUnsupported)
}

// stewardDeclares reports whether the steward's settled connection declares
// feature. A steward that does not is ended by endUnsupported. When the
// capabilities cannot be read nothing is sent: the device slot is freed and the
// entry is left dispatched for background maintenance to re-queue.
func (d *Dispatcher) stewardDeclares(ctx context.Context, deviceID string, exec *script.QueuedExecution, feature string,
	endUnsupported func(ctx context.Context, deviceID string, exec *script.QueuedExecution)) bool {
	supported, err := false, errNoCapabilitySource
	if source, ok := d.signingVersions.(lockedLibraryRunSource); ok {
		supported, err = source.SupportsFeature(ctx, deviceID, feature)
	}
	if err != nil {
		d.logger.Warn("Execution not sent: steward capabilities unavailable",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
			"error", logging.SanitizeLogValue(err.Error()))
		d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
		return false
	}
	if !supported {
		endUnsupported(ctx, deviceID, exec)
	}
	return supported
}

// admitUnlockedPersonRun decides whether a person's run now of a library script
// (an entry that records script.MetaPersonRunSignature) may be sent to a steward
// that is not locked (Epic #6900): every steward the run reaches verifies the
// person's signature before the script starts, so the steward must declare
// FeaturePersonRunVerified (otherwise the job ends "run_unsupported" and nothing is
// sent) and the signature must not have expired (otherwise, as for a locked
// target, the job ends "expired" with the text that it expired). A person's run
// whose entry carries no readable signature (a retry copy, a damaged record) is
// never sent as an unsigned run (refuseUnsignedPersonRun). Every other entry (an
// inline command; a schedule, event, grant or API key run) is admitted unchanged.
func (d *Dispatcher) admitUnlockedPersonRun(ctx context.Context, deviceID string, exec *script.QueuedExecution) bool {
	if !isPersonRun(exec) {
		return true
	}
	sig, ok := exec.PersonRunSignature()
	if !ok {
		d.refuseUnsignedPersonRun(ctx, deviceID, exec)
		return false
	}
	if !d.stewardDeclares(ctx, deviceID, exec, controlplaneTypes.FeaturePersonRunVerified, d.endRunUnsupported) {
		return false
	}
	if !time.Now().Before(sig.ExpiresAt) {
		d.endExpiredPersonRun(ctx, deviceID, exec)
		return false
	}
	return true
}

// endRunUnsupported ends a person's run of a library script whose unlocked
// steward's version cannot verify the person's run signature: the job records
// result code "run_unsupported" and nothing is sent. Only a first attempt carries
// the signature, so there is no retry text.
func (d *Dispatcher) endRunUnsupported(ctx context.Context, deviceID string, exec *script.QueuedExecution) {
	d.logger.Warn("Execution refused: steward version cannot verify a person's run of a library script",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID))
	d.endRefused(ctx, deviceID, exec, runUnsupportedCode, RunCompletionSink.RecordJobRunUnsupported)
}

// retryLockedRunUnsupportedText is the job text for the retry of an idempotent
// run whose locked steward cannot run a library script while locked: the first
// attempt ran on the device, so the text must not say that nothing was sent. It
// is worded as script.RetryNotDeliveredText.
const retryLockedRunUnsupportedText = retryLockedRunPrefix +
	"this steward's version cannot run a library script while it is locked down; update the steward"

// retryLockedRunPrefix starts the job text of a retry not sent to a locked steward.
const retryLockedRunPrefix = "retry not sent: an earlier attempt ran on the device and failed; "

// endLockedRunUnsupported ends a library script the locked steward's version
// cannot run while locked. A first attempt records result code
// "locked_run_unsupported". The retry of an idempotent run (retry_count > 0)
// follows an attempt that did run on the device, so, as recordNotDelivered does,
// it records a plain failure whose text says so.
func (d *Dispatcher) endLockedRunUnsupported(ctx context.Context, deviceID string, exec *script.QueuedExecution) {
	d.logger.Warn("Execution refused: steward version cannot run a library script while locked down",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID))
	record := RunCompletionSink.RecordJobLockedRunUnsupported
	if metaInt(exec.Metadata["retry_count"]) > 0 {
		record = func(sink RunCompletionSink, ctx context.Context, runID, jobID, executionID string) error {
			return sink.RecordJobResult(ctx, runID, jobID, executionID, true, "", retryLockedRunUnsupportedText, 1)
		}
	}
	d.endRefused(ctx, deviceID, exec, "locked_run_unsupported", record)
}

// endLockedRun ends a library script that cannot reach its locked steward, with
// code ("locked_run_unsigned" or "locked_run_dna_parameter") and text, its
// controller text; a first attempt is recorded by first. As
// endLockedRunUnsupported does, a retry (retry_count > 0) records a plain failure
// whose text says an earlier attempt ran. Only an operator-origin entry reaches
// this function: the retry of a run no person signed, such as a schedule's, is
// refused by the lockdown gate first (refuseLockedDown). A retry that reaches it
// is an operator-origin copy (a person's run is never re-queued, and RetryCopy
// keeps the operator principal and drops the signature) whose earlier attempt
// already ran on the device.
func (d *Dispatcher) endLockedRun(ctx context.Context, deviceID string, exec *script.QueuedExecution, code, text string, first lockedRunRecord) {
	d.logger.Warn("Execution refused: a library script for a locked steward cannot be sent",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
		"result_code", code)
	record := first
	if metaInt(exec.Metadata["retry_count"]) > 0 {
		record = func(sink RunCompletionSink, ctx context.Context, runID, jobID, executionID string) error {
			return sink.RecordJobResult(ctx, runID, jobID, executionID, true, "", retryLockedRunPrefix+text, 1)
		}
	}
	d.endRefused(ctx, deviceID, exec, code, record)
}

// skipScriptStatusUnavailable frees the device slot of an execute_script that was
// not sent because the steward's lockdown status could not be established. The
// dispatched entry is left for background maintenance to re-queue.
func (d *Dispatcher) skipScriptStatusUnavailable(deviceID string, exec *script.QueuedExecution, err error) {
	d.logStatusUnavailable(deviceID, exec, err)
	d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
}

// abortScriptSend handles a failed execute_script send. A lockdown refusal ends
// the execution as refused; an unavailable lockdown status and any other failure
// free the device slot and leave the dispatched entry for background maintenance
// to re-queue.
func (d *Dispatcher) abortScriptSend(ctx context.Context, deviceID string, exec *script.QueuedExecution, err error) {
	if errors.Is(err, controlplaneInterfaces.ErrStewardLockedDown) {
		d.refuseLockedDown(ctx, deviceID, exec)
		return
	}
	if errors.Is(err, controlplaneInterfaces.ErrStewardStatusUnavailable) {
		d.skipScriptStatusUnavailable(deviceID, exec, err)
		return
	}
	var revoked *errOriginRevoked
	if errors.As(err, &revoked) {
		d.endRevoked(ctx, deviceID, exec, revoked.reason)
		d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
		return
	}
	if errors.Is(err, errExecutionNotDispatched) {
		d.logNotDispatched(deviceID, exec)
		d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
		return
	}
	d.logger.Error("Failed to send execute_script command",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
		"error", logging.SanitizeLogValue(err.Error()))
	// Free the lock only while this execution still holds it: a cancel may already
	// have released it and another execution taken it.
	d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
}

// logNotDispatched records that an execution was ended before it was sent.
func (d *Dispatcher) logNotDispatched(deviceID string, exec *script.QueuedExecution) {
	d.logger.Info("Execution left the dispatched state before its send (cancelled); not sent",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID))
}

// releaseDevice frees the slot of deviceID whichever execution holds it. It is only
// for a dispatch that holds the slot and has no execution yet; once the execution is
// known, a cancel or the poll may already have freed the slot for a newer one, so
// use releaseDeviceIfExecution.
//
// The metadata is deleted before the channel is drained: in the other order it
// would delete the metadata of the dispatch that takes the slot in between, and no
// release path could free that slot again.
func (d *Dispatcher) releaseDevice(deviceID string) {
	d.lockMetaMu.Lock()
	delete(d.lockMetaMap, deviceID)
	d.lockMetaMu.Unlock()
	d.drainDevice(deviceID)
}

// drainDevice empties the slot of deviceID. The caller has already deleted the
// slot's metadata.
func (d *Dispatcher) drainDevice(deviceID string) {
	select {
	case <-d.lockForDevice(deviceID):
	default:
	}
}

// releaseDeviceIfExecution releases the device lock only when the currently-held
// executionID matches. This prevents a stale cancel or late sweep entry from
// accidentally releasing a lock now held by a newer execution for the same device.
// Returns true if the lock was released.
//
// The metadata is deleted under lockMetaMu before the channel is drained. Between
// deletion and drain, tryAcquireDevice cannot succeed (channel still full), so no
// new dispatch can start in that window.
func (d *Dispatcher) releaseDeviceIfExecution(deviceID, executionID string) bool {
	d.lockMetaMu.Lock()
	entry, ok := d.lockMetaMap[deviceID]
	if !ok || entry.executionID != executionID {
		d.lockMetaMu.Unlock()
		return false
	}
	delete(d.lockMetaMap, deviceID)
	d.lockMetaMu.Unlock()

	d.drainDevice(deviceID)
	return true
}

// ReleaseDeviceForCancelledExecution releases the per-device dispatch lock for
// deviceID when the currently-held execution matches executionID. It is called
// by run.Manager when it cancels a run or closes an expired job, so the device is
// unblocked immediately when this node holds the lock. A lock another node holds is
// freed by that node's poll (releaseEndedLocks).
//
// Returns true if the lock was released; false if the lock is held by a different
// (newer) execution or is not currently held.
func (d *Dispatcher) ReleaseDeviceForCancelledExecution(deviceID, executionID string) bool {
	// The cancelled execution has no further use of its grant, lock held or not.
	d.endGrant(deviceID, executionID, grantEndFinal)
	released := d.releaseDeviceIfExecution(deviceID, executionID)
	if released {
		d.logger.Info("Device lock released for cancelled execution",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(executionID))
	}
	return released
}

// sweepExpiredLocks checks all held device locks and releases any whose TTL has
// elapsed without a completion event. The TTL is derived from the execution's own
// Timeout (× lockGraceMultiplier); zero-Timeout executions use defaultLockTTL.
// A Warn-level event with "event"="device_lock_ttl_released" is emitted for each
// release so wedge incidents are distinguishable in logs from normal completions.
func (d *Dispatcher) sweepExpiredLocks() {
	now := time.Now()

	d.lockMetaMu.Lock()
	type expiredEntry struct {
		deviceID    string
		executionID string
	}
	var expired []expiredEntry
	for deviceID, meta := range d.lockMetaMap {
		ttl := meta.lockTTL
		if ttl == 0 {
			ttl = d.defaultLockTTL
		}
		if now.Sub(meta.acquiredAt) > ttl {
			expired = append(expired, expiredEntry{deviceID, meta.executionID})
		}
	}
	d.lockMetaMu.Unlock()

	for _, e := range expired {
		// The execution's lock lifetime is over, so is its grant's: end it even
		// when a completion or cancel released the lock first. The grant is keyed
		// by device and execution, so a newer execution's grant is untouched.
		d.endGrant(e.deviceID, e.executionID, grantEndFinal)
		if d.releaseDeviceIfExecution(e.deviceID, e.executionID) {
			d.logger.Warn("Device lock TTL exceeded; releasing wedged lock",
				"event", "device_lock_ttl_released",
				"device_id", logging.SanitizeLogValue(e.deviceID),
				"execution_id", logging.SanitizeLogValue(e.executionID))
		}
	}
}

// heldLock names the execution that holds a device's slot.
type heldLock struct {
	deviceID, executionID string
}

// heldExecutions lists the device slots whose execution is known. A slot taken by a
// dispatch that has not dequeued its execution yet is left out.
func (d *Dispatcher) heldExecutions() []heldLock {
	d.lockMetaMu.Lock()
	defer d.lockMetaMu.Unlock()
	held := make([]heldLock, 0, len(d.lockMetaMap))
	for deviceID, meta := range d.lockMetaMap {
		if meta.executionID != "" {
			held = append(held, heldLock{deviceID, meta.executionID})
		}
	}
	return held
}

// releaseEndedLocks frees every held device slot whose execution is no longer
// active in the queue. The slot is in this node's memory, so this is how the node
// learns that another node cancelled the execution, closed its expired job or
// recorded its result.
//
// A slot whose queue entry cannot be read is kept. The entry is read by itself
// (ActiveExecution): the device's list of active entries leaves out one that cannot
// be opened, which would read as an execution that ended.
func (d *Dispatcher) releaseEndedLocks(ctx context.Context) {
	unread := 0
	var lastErr error
	for _, held := range d.heldExecutions() {
		if ctx.Err() != nil {
			return
		}
		active, err := d.queue.ActiveExecution(held.deviceID, held.executionID)
		if err != nil {
			unread++
			lastErr = err
			continue
		}
		if active != nil {
			continue
		}
		d.endGrant(held.deviceID, held.executionID, grantEndFinal)
		if d.releaseDeviceIfExecution(held.deviceID, held.executionID) {
			d.logger.Info("Device lock released: its execution is no longer active in the queue",
				"event", "device_lock_execution_ended",
				"device_id", logging.SanitizeLogValue(held.deviceID),
				"execution_id", logging.SanitizeLogValue(held.executionID))
		}
	}
	if lastErr != nil {
		d.logger.Warn("Device locks kept: the queue entries of their executions could not be read",
			"locks", unread,
			"error", logging.SanitizeLogValue(lastErr.Error()))
	}
}

// poll is one tick of the poll loop. The sweeps run first, so that a device slot
// they free is available to the dispatchAll of the same tick.
func (d *Dispatcher) poll(ctx context.Context) {
	d.sweepExpiredLocks()
	d.sweepActionJobs(ctx)
	d.releaseEndedLocks(ctx)
	d.dispatchAll(ctx)
}

// pollLoop runs poll on each poll interval tick.
// The initial dispatch on startup is handled synchronously by Start.
func (d *Dispatcher) pollLoop() {
	defer d.wg.Done()

	ticker := time.NewTicker(d.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			d.poll(d.ctx)
		}
	}
}

// dispatchAll iterates all devices with pending executions and dispatches each.
func (d *Dispatcher) dispatchAll(ctx context.Context) {
	execsByDevice := d.queue.ListQueuedExecutions()
	for deviceID := range execsByDevice {
		if ctx.Err() != nil {
			return
		}
		deviceID := deviceID
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.dispatchForDevice(ctx, deviceID)
		}()
	}
}

// dispatchForDevice sends the next queued execution for a device.
//
// The per-device lock is acquired BEFORE calling DequeueForDevice. If the lock
// is already held (another execution is in-flight), the device is skipped
// entirely — its executions remain in queued state and will be dispatched on
// the next heartbeat or poll cycle after the current execution completes.
//
// The lock is released on error (before the command is sent) or by one of the
// release paths listed on Dispatcher.
func (d *Dispatcher) dispatchForDevice(ctx context.Context, deviceID string) {
	if ctx.Err() != nil {
		return
	}
	// Issue #4528: with a shared queue, only the node holding the steward's
	// session dispatches to it, so the dispatching node is also the node that
	// receives the result. Other nodes leave the work queued.
	if !d.servesDevice(deviceID) {
		return
	}

	// Acquire per-device slot BEFORE dequeuing.
	if !d.tryAcquireDevice(deviceID) {
		// Another execution is in-flight for this device — skip this cycle.
		return
	}

	executions, err := d.queue.DequeueForDevice(deviceID)
	if err != nil {
		d.logger.Error("Failed to dequeue for device", "device_id", logging.SanitizeLogValue(deviceID), "error", logging.SanitizeLogValue(err.Error()))
		d.releaseDevice(deviceID)
		return
	}

	if len(executions) == 0 {
		d.releaseDevice(deviceID)
		return
	}

	// Dispatch only the first execution to enforce one-job-per-device serialization.
	// Remaining executions (if any) were moved to dispatched state by DequeueForDevice;
	// the queue's background maintenance (RequeueStale) will move them back to queued
	// after dispatchTimeout so they can be picked up in a future cycle.
	exec := executions[0]

	// An execution an operator API call created carries the operator-origin
	// marker on every send below (Issue #5665); any other execution carries none.
	ctx = d.withExecutionOrigin(ctx, exec)

	// A steward action takes its own path: no script is prepared, no relay grant
	// is created, and the command is steward_action, not execute_script. It records
	// no run origin and is not origin-checked (Epic #6900): it is one operator-signed
	// action with its own short expiry (StewardActionTTL), verified end to end by the
	// steward, and it never gets API access, which is what the origin check ends.
	if script.IsStewardAction(exec.Kind) {
		d.dispatchStewardAction(ctx, deviceID, exec)
		return
	}

	// Record executionID and lock TTL now that we know the execution.
	d.setLockExecution(deviceID, exec.ExecutionID, exec.Timeout)

	// A run whose origin was revoked while it waited is never sent (Epic #6900). A
	// locked-down steward gets nothing automatic, and nothing the controller
	// resolves for it: refuse before the payload is prepared, and for an
	// operator-origin run prepare it without a controller-resolved environment.
	exec, locked, ok := d.admitScript(ctx, deviceID, exec)
	if !ok {
		return
	}

	prepared, err := d.queue.PrepareExecutionForDevice(ctx, deviceID, "", exec)
	if err != nil {
		d.logger.Error("Failed to prepare execution",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
			"error", logging.SanitizeLogValue(err.Error()))
		d.abortScriptPrepare(ctx, deviceID, exec, err)
		return
	}

	if err := d.sendScriptCommand(ctx, deviceID, exec, prepared, locked); err != nil {
		d.abortScriptSend(ctx, deviceID, exec, err)
		return
	}

	// Lock is intentionally NOT released here, so that no second execution is
	// dispatched while the first is running (see the release paths on Dispatcher).
}

// metaInt reads an integer metadata value. A durable queue store returns
// metadata through a JSON round-trip, so numbers arrive as float64 (or
// json.Number) rather than int; reading only int would reset a retry counter
// to 0 on every attempt and retry an idempotent failure forever (Issue #4528).
func metaInt(v interface{}) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	}
	return 0
}

// currentTerm returns the fencing term from the configured TermSource, or 0 when
// none is set.
func (d *Dispatcher) currentTerm() uint64 {
	if d.termSource == nil {
		return 0
	}
	return d.termSource.GetTerm()
}

// signCommand wraps cmd in a SignedCommand, signing it with the controller's
// command signer when one is configured. The signature covers the whole command
// as sent; it is the controller's outer layer and is independent of any operator
// envelope carried in the params. The payload version follows the target steward's
// connection (v1 on the floor profile, v2 otherwise).
func (d *Dispatcher) signCommand(cmd *controlplaneTypes.Command) (*controlplaneTypes.SignedCommand, error) {
	// d.ctx ends the resolver's bounded wait for an undeclared connection when the
	// dispatcher stops.
	sc, err := controlplaneTypes.SignCommandForSteward(d.ctx, d.signingVersions, cmd, d.signer)
	if err != nil {
		return nil, err
	}
	// Fail closed: a chain that cannot be built stops the command rather than
	// letting it out unchained to a locked-down steward.
	if err := d.signerChains.Attach(sc, d.signer); err != nil {
		d.logger.Error("Signer certificate chain unavailable; command not sent",
			"command_type", string(cmd.Type),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, fmt.Errorf("attach signer chain: %w", err)
	}
	return sc, nil
}

// Operator-credential keys of an inline command: the X.509 set or the WebAuthn set
// (which includes the per-steward roster manifest the steward verifies it against).
var (
	adhocX509Keys     = actionX509Keys
	adhocWebAuthnKeys = append(append([]string{}, actionWebAuthnKeys...), "webauthn_manifest")
	adhocEnvelopeKeys = append(append(append([]string{}, adhocX509Keys...), adhocWebAuthnKeys...), "nonce", "expires_at")
)

func hasParams(params map[string]interface{}, keys []string) bool {
	for _, key := range keys {
		if _, ok := params[key]; !ok {
			return false
		}
	}
	return true
}

// copyDeclaredParameters returns the command's own copy of the resolved
// parameters, or nil when there are none.
func copyDeclaredParameters(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for name, value := range in {
		out[name] = value
	}
	return out
}

// BuildScriptCommandParams builds the execute_script command params for a prepared
// execution. For a library run (exec.ScriptRef set) it forwards the library identity
// and the stored signature (script_id, signature_algorithm, signature_value,
// signature_public_key) so the steward verifies the script against its trusted keys;
// the script ID comes from exec.ScriptRef because synthesis sets only ScriptRef.
// An inline run carries none of those four params.
func BuildScriptCommandParams(exec *script.QueuedExecution, prepared *script.PreparedExecution) map[string]interface{} {
	params := map[string]interface{}{
		"execution_id":   exec.ExecutionID,
		"script_content": base64.StdEncoding.EncodeToString([]byte(prepared.ScriptContent)),
		"shell":          string(exec.Shell),
	}
	for _, key := range adhocEnvelopeKeys {
		if value, ok := exec.Metadata[key].(string); ok && value != "" {
			params[key] = value
		}
	}
	// Issue #3694: forward the operator-signed target list alongside the signature
	// metadata above — the steward independently verifies its own ID is a member
	// before executing an inline command.
	if targets := extractMetaStringSlice(exec.Metadata, "targets"); len(targets) > 0 {
		params["targets"] = targets
	}
	if exec.ScriptRef != "" {
		params["script_id"] = exec.ScriptRef
		params["signature_algorithm"] = prepared.SignatureAlgorithm
		params["signature_value"] = prepared.SignatureValue
		params["signature_public_key"] = prepared.SignaturePublicKey
		// The declared parameters the controller resolved when the run was
		// queued travel as data; the steward hands them to the script as
		// environment variables. Never logged: a value may be a secret.
		if declared := copyDeclaredParameters(exec.Parameters); declared != nil {
			params["parameters"] = declared
		}
	}

	if exec.ExecutionContext != "" {
		params["execution_context"] = string(exec.ExecutionContext)
	}

	// One timeout per execution: the steward bounds the run by it and the relay
	// grant lives exactly as long (sendScriptCommand uses the same value).
	params["timeout_seconds"] = int64(script.EffectiveScriptTimeout(exec.Timeout).Seconds())

	if len(prepared.Environment) > 0 {
		params["environment"] = prepared.Environment
	}

	// The steward starts the relay only for a command that names a scope; it is
	// the scope the grant below holds.
	if scope := runAPIScope(exec, prepared); len(scope) > 0 {
		params["required_api_scope"] = scope
	}
	return params
}

// scriptCommandParams builds the execute_script params of exec after the content
// size cap: BuildLockedLibraryRunParams for a library script to a locked target,
// BuildPersonRunParams for a person's run of a library script to an unlocked one,
// BuildScriptCommandParams for every other command. An inline command must carry
// its operator credential (checkAdhocCredential).
func (d *Dispatcher) scriptCommandParams(exec *script.QueuedExecution, prepared *script.PreparedExecution, locked bool) (map[string]interface{}, error) {
	// Enforce decoded script content size cap before base64 encoding.
	if content := prepared.ScriptContent; len(content) > maxScriptContentBytes {
		return nil, fmt.Errorf("script exceeds maximum inline size of 1 MB (execution_id=%s, size=%d bytes)",
			exec.ExecutionID, len(content))
	}
	params := BuildScriptCommandParams(exec, prepared)
	_, personRun := exec.PersonRunSignature()
	var err error
	switch {
	case exec.ScriptRef == "":
	case locked:
		params, err = BuildLockedLibraryRunParams(exec, prepared)
	case personRun:
		params, err = BuildPersonRunParams(exec, prepared)
	}
	if err != nil {
		return nil, err
	}
	if err := d.checkAdhocCredential(exec, params); err != nil {
		return nil, err
	}
	return params, nil
}

// errNoPersonRunSignature reports a library script for a locked target whose
// entry records no readable person's run signature.
var errNoPersonRunSignature = errors.New("library script for a locked steward carries no person's run signature")

// BuildLockedLibraryRunParams builds the execute_script params of a library script
// for a locked steward (Epic #6900): BuildScriptCommandParams, then the person's
// run signature the entry records (script.MetaPersonRunSignature), forwarded
// intact (withPersonRunProof). The parameters are exactly the signed values (never
// a DNA or controller-resolved value). An entry without a readable signature is an
// error: nothing is sent.
func BuildLockedLibraryRunParams(exec *script.QueuedExecution, prepared *script.PreparedExecution) (map[string]interface{}, error) {
	sig, ok := exec.PersonRunSignature()
	if !ok {
		return nil, errNoPersonRunSignature
	}
	return withPersonRunProof(BuildScriptCommandParams(exec, prepared), sig, copyDeclaredParameters(sig.Parameters)), nil
}

// BuildPersonRunParams builds the execute_script params of a person's run of a
// library script for a steward that is not locked (Epic #6900):
// BuildScriptCommandParams (the publisher signature included: the steward still
// verifies it), then the person's run signature the entry records, forwarded
// intact (withPersonRunProof). The parameters are the signed values plus, for
// exactly the names the person signed as controller-filled, the value the
// controller resolved for this device when the run was queued; those names travel
// as controller_parameters, so the steward takes them out and rebuilds the signed
// content from the rest. A controller-filled name the device resolved no value for
// is sent no value, and the steward runs the script without it, as a run no person
// signed would run. An entry without a readable
// signature is an error: nothing is sent.
func BuildPersonRunParams(exec *script.QueuedExecution, prepared *script.PreparedExecution) (map[string]interface{}, error) {
	sig, ok := exec.PersonRunSignature()
	if !ok {
		return nil, errNoPersonRunSignature
	}
	parameters := make(map[string]string, len(sig.Parameters)+len(sig.ControllerParameters))
	for name, value := range sig.Parameters {
		parameters[name] = value
	}
	for _, name := range sig.ControllerParameters {
		if value, resolved := exec.Parameters[name]; resolved {
			parameters[name] = value
		}
	}
	params := withPersonRunProof(BuildScriptCommandParams(exec, prepared), sig, copyDeclaredParameters(parameters))
	if len(sig.ControllerParameters) > 0 {
		params["controller_parameters"] = append([]string(nil), sig.ControllerParameters...)
	}
	return params, nil
}

// withPersonRunProof sets on params the parameters a person's run delivers
// (parameters; none when nil) and the person's run signature sig, forwarded intact:
// targets, nonce, expires_at and execution_context are the signed envelope
// coordinates; the proof goes under run_signature_* (X.509) or webauthn_* with the
// steward's roster manifest, never under the publisher signature params.
func withPersonRunProof(params map[string]interface{}, sig *script.PersonRunSignature, parameters map[string]string) map[string]interface{} {
	delete(params, "parameters")
	if parameters != nil {
		params["parameters"] = parameters
	}
	delete(params, "execution_context")
	if sig.ExecutionContext != "" {
		params["execution_context"] = sig.ExecutionContext
	}
	params["targets"] = append([]string(nil), sig.Targets...)
	params["nonce"] = sig.Nonce
	params["expires_at"] = sig.ExpiresAt.UTC().Format(time.RFC3339)
	if sig.IsWebAuthn() {
		params["webauthn_authenticator_data"] = sig.WebAuthnAuthenticatorData
		params["webauthn_client_data_json"] = sig.WebAuthnClientDataJSON
		params["webauthn_signature"] = sig.WebAuthnSignature
		params["webauthn_credential_id"] = sig.WebAuthnCredentialID
		params["webauthn_manifest"] = sig.WebAuthnManifest
		return params
	}
	params["run_signature_algorithm"] = sig.Algorithm
	params["run_signature_value"] = sig.Value
	params["run_signature_public_key"] = sig.PublicKey
	return params
}

// runAPIScope is the API scope of exec's relay grant at this dispatch: for a
// pinned execution the scope prepare decided from the pinned content's permission
// lists now. An execution whose scope prepare did not decide (no pin) gets none, so
// the steward starts no relay: a required_api_scope an entry stored by an older
// controller still carries in its Metadata is never a grant scope.
func runAPIScope(_ *script.QueuedExecution, prepared *script.PreparedExecution) []string {
	if prepared != nil && prepared.APIScopeDecided {
		return prepared.APIScope
	}
	return nil
}

// withholdAPIScope returns prepared unchanged for an unlocked target. For a locked
// one it returns a copy whose API scope is decided and empty (Epic #6900): the
// command names no required_api_scope, no relay grant is created, and a grant an
// earlier send of the execution left live is ended.
func withholdAPIScope(prepared *script.PreparedExecution, locked bool) *script.PreparedExecution {
	if !locked || prepared == nil {
		return prepared
	}
	withheld := *prepared
	withheld.APIScope, withheld.APIScopeDecided = nil, true
	return &withheld
}

// sendScriptCommand builds and transmits a CommandExecuteScript via the control
// plane. A person's run of a library script carries the person's run proof to every
// target (BuildLockedLibraryRunParams, BuildPersonRunParams); every other command
// is BuildScriptCommandParams. A locked target's command names no API scope
// (withholdAPIScope), and when the script declares one the job records the
// command's ID before the send.
func (d *Dispatcher) sendScriptCommand(ctx context.Context, deviceID string, exec *script.QueuedExecution, prepared *script.PreparedExecution, locked bool) error {
	apiWithheld := locked && len(runAPIScope(exec, prepared)) > 0
	prepared = withholdAPIScope(prepared, locked)
	params, err := d.scriptCommandParams(exec, prepared, locked)
	if err != nil {
		return err
	}

	grantCreated, err := d.createRunGrant(deviceID, exec, runAPIScope(exec, prepared), prepared != nil && prepared.APIScopeDecided)
	if err != nil {
		return err
	}
	if err := d.recheckOrigin(ctx, deviceID, exec, grantCreated); err != nil {
		return err
	}

	cmd := &controlplaneTypes.Command{
		ID:        uuid.New().String(),
		Type:      controlplaneTypes.CommandExecuteScript,
		StewardID: deviceID,
		Timestamp: time.Now(),
		Params:    params,
		Term:      d.currentTerm(),
	}

	// A command that is not sent leaves no use for the grant: end it before
	// returning so a failed dispatch does not leave a live relay credential. It
	// is ended as not sent, so the re-send of the re-queued entry revives it.
	notSent := func(err error) error {
		if grantCreated {
			d.endGrant(deviceID, exec.ExecutionID, grantEndSendFailed)
		}
		return err
	}
	signed, err := d.signCommand(cmd)
	if err != nil {
		return notSent(err)
	}
	stamp, err := d.beforeSend(ctx, exec, signed, apiWithheld)
	if err != nil {
		return notSent(err)
	}

	if err := d.sendIfHeld(ctx, signed, d.setLockCommand(deviceID, exec.ExecutionID, cmd.ID)); err != nil {
		d.clearUnsentStamp(ctx, stamp, err)
		return notSent(err)
	}

	d.logger.Info("Sent execute_script command",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
		"shell", logging.SanitizeLogValue(string(exec.Shell)))

	return nil
}

// sendIfHeld hands signed to the control plane when its execution still holds the
// device slot (held), and otherwise returns errExecutionNotDispatched.
func (d *Dispatcher) sendIfHeld(ctx context.Context, signed *controlplaneTypes.SignedCommand, held bool) error {
	if !held {
		return errExecutionNotDispatched
	}
	if err := d.controlPlane.SendCommand(ctx, signed); err != nil {
		return fmt.Errorf("send command: %w", err)
	}
	return nil
}

// sendStamp identifies the run job of one send attempt and what the attempt
// recorded on it. runID and jobID name that job when the dispatcher has a run
// sink and the execution's metadata carries workflow_run_id and job_id, whether
// or not the attempt recorded anything; otherwise they are empty. at is set
// when the attempt set the send stamp; withheldCommand when it recorded its
// command as one sent without the script's declared cfg API access. The attempt
// recorded nothing when both are empty.
type sendStamp struct {
	runID, jobID    string
	at              time.Time
	withheldCommand string
}

// beforeSend is the last step before a signed execute_script is sent: the signed
// ad-hoc check, then, for a command that leaves out the API scope its script
// declares (apiWithheld), the record of its ID on the job, then the send stamp.
// The job is stamped before the send, so a command that may have reached the
// steward is never reported as not run. An error means the command must not be
// sent, and leaves the job as it was: a command that withholds the script's API
// access never goes out without the job saying so. A send with access records
// nothing, because only a command whose ID the job records is reported as run
// without access.
func (d *Dispatcher) beforeSend(ctx context.Context, exec *script.QueuedExecution, signed *controlplaneTypes.SignedCommand, apiWithheld bool) (sendStamp, error) {
	if err := d.checkAdhocSigned(signed); err != nil {
		return sendStamp{}, err
	}
	var stamp sendStamp
	if d.runSink == nil {
		return stamp, nil
	}
	stamp.runID, _ = exec.Metadata["workflow_run_id"].(string)
	stamp.jobID, _ = exec.Metadata["job_id"].(string)
	if stamp.runID == "" || stamp.jobID == "" {
		return sendStamp{}, nil
	}
	if apiWithheld {
		if err := d.runSink.RecordJobAPIAccess(ctx, stamp.runID, stamp.jobID, signed.Command.ID); err != nil {
			return sendStamp{}, err
		}
		stamp.withheldCommand = signed.Command.ID
	}
	var err error
	if stamp.at, err = d.stampJobSent(ctx, exec, stamp.runID, stamp.jobID); err != nil {
		d.restoreAPIAccess(ctx, stamp)
		return sendStamp{}, err
	}
	return stamp, nil
}

// restoreAPIAccess undoes the API access record of a send attempt whose command
// is not sent, so that a job never names a command that cannot report. A failure
// to restore is logged; the record then names a command no result will come from.
func (d *Dispatcher) restoreAPIAccess(ctx context.Context, stamp sendStamp) {
	if stamp.withheldCommand == "" {
		return
	}
	if err := d.runSink.RestoreJobAPIAccess(ctx, stamp.runID, stamp.jobID, stamp.withheldCommand); err != nil {
		d.logger.Warn("Failed to undo the API access record of a command that was not sent",
			"run_id", logging.SanitizeLogValue(stamp.runID),
			"job_id", logging.SanitizeLogValue(stamp.jobID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// stampJobSent records on the run job of a tracked execution that its command is
// about to be sent for the first time, and returns the time it recorded: zero for
// an untracked execution, or a job that already has a stamp.
func (d *Dispatcher) stampJobSent(ctx context.Context, exec *script.QueuedExecution, runID, jobID string) (time.Time, error) {
	if !script.JobSendTracked(exec.Metadata) {
		return time.Time{}, nil
	}
	// Microseconds, the coarsest precision a run store keeps, so that the stamp
	// can be matched again when it is cleared.
	at := time.Now().UTC().Truncate(time.Microsecond)
	stamped, err := d.runSink.MarkScriptJobSent(ctx, runID, jobID, at)
	if err != nil || !stamped {
		return time.Time{}, err
	}
	return at, nil
}

// clearUnsentStamp removes what this attempt recorded when sendErr proves the
// command never left the controller. A failure to clear is logged and leaves the
// record, so the job is reported as sent rather than as not run.
func (d *Dispatcher) clearUnsentStamp(ctx context.Context, stamp sendStamp, sendErr error) {
	if stamp.jobID == "" || !provesNotSent(sendErr) {
		return
	}
	d.restoreAPIAccess(ctx, stamp)
	if stamp.at.IsZero() {
		return
	}
	if err := d.runSink.ClearScriptJobSent(ctx, stamp.runID, stamp.jobID, stamp.at); err != nil {
		d.logger.Warn("Failed to clear the send record of a command that was not sent",
			"run_id", logging.SanitizeLogValue(stamp.runID),
			"job_id", logging.SanitizeLogValue(stamp.jobID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// provesNotSent reports whether a send error shows that the command never left the
// controller. Any other error may follow a delivery.
func provesNotSent(err error) bool {
	if errors.Is(err, controlplaneInterfaces.ErrDeliveryOutcomeUnknown) {
		return false
	}
	return errors.Is(err, errExecutionNotDispatched) ||
		errors.Is(err, controlplaneInterfaces.ErrStewardNotConnected) ||
		errors.Is(err, controlplaneInterfaces.ErrStewardLockedDown) ||
		errors.Is(err, controlplaneInterfaces.ErrStewardStatusUnavailable)
}

// checkAdhocCredential refuses an ad-hoc execution, when signed ad-hoc is
// required, whose params do not carry a complete operator credential.
func (d *Dispatcher) checkAdhocCredential(exec *script.QueuedExecution, params map[string]interface{}) error {
	if d.requireSignedAdhoc && exec.ScriptRef == "" {
		// Exactly the credential the operator presented must be complete: the full
		// X.509 set or the full WebAuthn set (roster manifest included). A partial
		// set of either is refused.
		if !hasParams(params, adhocX509Keys) && !hasParams(params, adhocWebAuthnKeys) {
			return fmt.Errorf("signed ad-hoc execution missing a complete operator credential")
		}
	}
	return nil
}

// checkAdhocSigned refuses, when signed ad-hoc is required, a command that
// came back from signing without a usable signature.
func (d *Dispatcher) checkAdhocSigned(signed *controlplaneTypes.SignedCommand) error {
	if d.requireSignedAdhoc && (signed.Signature == nil ||
		signed.Signature.Signature == "" ||
		!signed.Signature.Algorithm.IsValid()) {
		return fmt.Errorf("signed ad-hoc execution refused unsigned command")
	}
	return nil
}

// createRunGrant creates the per-run relay grant of exec holding scope when the
// scope is not empty, then confirms the entry is still dispatched. It reports
// whether a grant was created; on a failed confirm the grant is already ended.
//
// decided is true when prepare decided scope from the pinned content: an empty
// decided scope ends a grant an earlier send of this execution left live, so the
// grant never outlasts a list that now allows nothing.
func (d *Dispatcher) createRunGrant(deviceID string, exec *script.QueuedExecution, scope []string, decided bool) (bool, error) {
	// Issue #1675: create JIT relay grant when the script requires API access.
	// scope is runAPIScope: for a pinned execution it was decided from the stored
	// permission lists of the pinned content at this dispatch (Epic #6900), never
	// from runtime input. A re-send that revives a grant ended by a failed send
	// gives it this scope; a re-send while the grant is live narrows it to the
	// entries this scope also holds, never widens it.
	if len(scope) == 0 && decided {
		d.endGrant(deviceID, exec.ExecutionID, grantEndFinal)
	}
	if len(scope) == 0 || d.grantManager == nil {
		return false, nil
	}
	tenantID, ok := exec.Metadata["tenant_id"].(string)
	if !ok || tenantID == "" {
		return false, fmt.Errorf("create execution grant: missing or invalid tenant_id in script metadata")
	}
	ttl := script.EffectiveScriptTimeout(exec.Timeout)
	origin, _ := exec.RunOrigin()
	if err := d.grantManager.CreateGrant(deviceID, tenantID, exec.ExecutionID, scope, ttl, origin); err != nil {
		return false, fmt.Errorf("create execution grant: %w", err)
	}
	// A cancel may have marked the entry between the dequeue and CreateGrant,
	// when its EndGrant found no grant to end. Re-read the entry now that the
	// grant exists: a cancel that lands after this check ends the grant itself.
	if err := d.confirmDispatched(deviceID, exec.ExecutionID); err != nil {
		return true, err
	}
	return true, nil
}

// errExecutionNotDispatched reports that the execution left the dispatched state
// or lost the device slot (a cancel, a sweep) between its dequeue and its send, so
// it is not sent.
var errExecutionNotDispatched = errors.New("execution is no longer dispatched to the device")

// confirmDispatched re-reads the queue entry of executionID after its grant was
// created and returns nil only when it is still deviceID's dispatched entry.
// Otherwise it ends the grant and returns an error so the command is not sent:
// for good when the entry is no longer active (cancelled), as not sent when it
// is still active but no longer dispatched or the read failed, so the entry's
// next send revives the grant.
func (d *Dispatcher) confirmDispatched(deviceID, executionID string) error {
	state, err := d.queue.ActiveEntryState(deviceID, executionID)
	switch {
	case err != nil:
		d.endGrant(deviceID, executionID, grantEndSendFailed)
		return fmt.Errorf("confirm dispatch: %w", err)
	case state == script.QueueStateDispatched:
		return nil
	case state == "":
		d.endGrant(deviceID, executionID, grantEndFinal)
	default:
		d.endGrant(deviceID, executionID, grantEndSendFailed)
	}
	return errExecutionNotDispatched
}

// grantEnd says how a relay grant ends.
type grantEnd int

const (
	// grantEndFinal ends the grant for good (completion, cancel, lock sweep).
	grantEndFinal grantEnd = iota
	// grantEndSendFailed ends the grant because its command was not sent; the
	// re-send may revive it.
	grantEndSendFailed
)

// endGrant ends the relay grant of (deviceID, executionID). Best-effort: a
// failure is logged and never masks the error that ended the use.
func (d *Dispatcher) endGrant(deviceID, executionID string, how grantEnd) {
	if d.grantManager == nil {
		return
	}
	end := d.grantManager.EndGrant
	if how == grantEndSendFailed {
		end = d.grantManager.EndGrantAfterFailedSend
	}
	if err := end(deviceID, executionID); err != nil {
		d.logger.Warn("Failed to end relay grant",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(executionID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// handleCompletionEvent processes EventScriptCompleted from stewards and calls
// AcknowledgeCompletion. The event's StewardID (from the mTLS-verified control
// plane connection) is used as the authoritative device identity — the
// execution_id field alone is never trusted, preventing a compromised steward
// from acknowledging another device's execution.
func (d *Dispatcher) handleCompletionEvent(ctx context.Context, event *controlplaneTypes.Event) error {
	// Both terminal event types are handled here (Issue #1995, root cause C):
	//   - EventScriptCompleted: the executor ran and produced a result.
	//   - EventCommandFailed:   the executor failed before producing a result
	//     (e.g. unsupported shell, temp-file error). Treated as a terminal FAILED
	//     completion so the run advances and the device lock is released.
	if event.Type != controlplaneTypes.EventScriptCompleted &&
		event.Type != controlplaneTypes.EventCommandFailed {
		return nil
	}
	commandFailed := event.Type == controlplaneTypes.EventCommandFailed

	deviceID, executionID, ok := d.completionIdentity(event)
	if !ok || d.answersUnqueuedRemoval(event, deviceID, executionID) {
		return nil
	}

	state := completionState(event, commandFailed)
	result := d.completionResult(event, commandFailed, deviceID, executionID)

	// Capture run-tracking metadata BEFORE AcknowledgeCompletion moves the entry
	// out of the active queue. The run synthesis layer threads workflow_run_id,
	// job_id, and idempotent flag through QueuedExecution.Metadata (Issue #1673,
	// Issue #1674).
	meta := d.captureCompletionMeta(deviceID, executionID)
	meta.ranCommand = ranCommand(event, commandFailed)

	// A steward action reports a result code, not script output. The code decides
	// the recorded outcome; an action is never retried — it was authorized once,
	// for one nonce (Issue #4625).
	actionResultCode, state := completionActionState(event, commandFailed, meta.isAction, state)

	// Determine whether to retry before acknowledging, so we hold the full QE.
	shouldRetry := meta.shouldRetry(state)

	// AcknowledgeCompletion moves the queue entry out of the active set. A failure
	// here (e.g. the entry was already evicted by a dispatch-timeout sweep) must NOT
	// prevent run/job tracking from advancing — otherwise the job would be stuck
	// pending forever even though the device lock is released, reproducing the very
	// stall this handler exists to fix (Issue #1995, root cause B3). The run-sink
	// update and grant consumption below therefore run regardless of ack success.
	ackErr := d.queue.AcknowledgeCompletion(executionID, deviceID, state, result)
	if ackErr != nil {
		d.logger.Error("Failed to acknowledge completion; recording terminal outcome anyway",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(executionID),
			"error", logging.SanitizeLogValue(ackErr.Error()))
	} else {
		d.logger.Info("Script execution completed",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(executionID),
			"state", state)
	}
	shouldRetry = d.retryAfterAck(deviceID, executionID, ackErr, shouldRetry)

	if shouldRetry {
		shouldRetry = d.requeueIdempotent(ctx, deviceID, meta)
	}

	// Advance run/job tracking only when not retrying. On retry, the job remains
	// in-progress until the retry execution reaches a terminal state. This runs
	// even when AcknowledgeCompletion failed so the job cannot be stuck pending.
	d.recordCompletionOutcome(ctx, deviceID, executionID, actionResultCode, state, result, shouldRetry, meta)

	d.finishCompletion(executionID, deviceID)
	return nil
}

// retryAfterAck reports whether a failed execution is still re-queued once its
// acknowledgement returned ackErr. A failed acknowledgement keeps the retry only
// while the entry is still active (queued or dispatched, for example after a
// dispatch-timeout requeue). An entry that is no longer active was ended
// elsewhere, such as by a steward refusal (HandleUnrecordedRejection) that
// cancelled it after the completion metadata was captured; an entry whose state
// cannot be read is treated the same way, so the execution is never sent again.
func (d *Dispatcher) retryAfterAck(deviceID, executionID string, ackErr error, shouldRetry bool) bool {
	if !shouldRetry || ackErr == nil {
		return shouldRetry
	}
	active, err := d.queue.ActiveEntryState(deviceID, executionID)
	switch {
	case err != nil:
		d.logger.Warn("Not retrying failed execution: its queue entry state could not be read",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(executionID),
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	case active == "":
		d.logger.Info("Not retrying failed execution: its queue entry is no longer active",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(executionID))
		return false
	}
	return true
}

// completionMeta is the run-tracking metadata of a queue entry, captured before
// AcknowledgeCompletion removes the entry from the active queue.
type completionMeta struct {
	runID, jobID                    string
	actionTenantID, actionCreatedBy string
	isIdempotent, isAction          bool
	// personRun is set for a person's run now of a library script (isPersonRun),
	// which is never re-queued.
	personRun  bool
	retryCount int
	origQE     *script.QueuedExecution
	// ranCommand is the command whose script reported the completion, empty
	// when the steward reports the script did not run (see ranCommand); it is
	// not read from the queue entry.
	ranCommand string
}

// ranCommand is the ID of the command whose script the completion event reports
// as run: the event's command ID for a script_completed event, and for a
// command_failed one whose details say the script's process had started
// (script_started, for example a script killed at its timeout). It is empty for
// every other command_failed event, where the steward reports it could not run
// the command (no logged-in user, invalid parameters, a relay or a process that
// could not start). A steward version that does not send script_started reports
// a script that started and then failed as one that could not run, so such a
// failure gives no note.
func ranCommand(event *controlplaneTypes.Event, commandFailed bool) string {
	if commandFailed && !scriptStartedDetail(event.Details) {
		return ""
	}
	return event.CommandID
}

// scriptStartedDetail reports whether a command_failed event's details say the
// script's process had started: script_started is the string "true", as it
// travels over gRPC, or the bool true an in-process event may carry.
func scriptStartedDetail(details map[string]interface{}) bool {
	switch v := details["script_started"].(type) {
	case string:
		return v == "true"
	case bool:
		return v
	}
	return false
}

// shouldRetry reports whether a failed execution is re-queued: an action is never
// retried, nor a person's run now of a library script (the person signed one
// attempt, whose single-use nonce it spent; its job ends with that attempt's
// result), and a script only once and only when it is idempotent.
func (m completionMeta) shouldRetry(state script.QueueState) bool {
	return !m.isAction && !m.personRun && state == script.QueueStateFailed && m.isIdempotent && m.retryCount < 1
}

// completionActionState applies the steward-action rule: the result code decides
// the recorded outcome. For a script it returns state unchanged.
func completionActionState(event *controlplaneTypes.Event, commandFailed, isAction bool, state script.QueueState) (string, script.QueueState) {
	if !isAction {
		return "", state
	}
	code := stewardActionResultCode(event, commandFailed)
	if code != "ok" {
		return code, script.QueueStateFailed
	}
	return code, script.QueueStateCompleted
}

// recordCompletionOutcome advances run/job tracking when the entry carries run
// metadata. This runs even when AcknowledgeCompletion failed so the job cannot be
// stuck pending, and is skipped for a script that is being retried.
func (d *Dispatcher) recordCompletionOutcome(ctx context.Context, deviceID, executionID, actionResultCode string, state script.QueueState, result *script.ExecutionResult, shouldRetry bool, m completionMeta) {
	if d.runSink == nil || m.runID == "" || m.jobID == "" {
		return
	}
	if m.isAction {
		d.recordActionOutcome(ctx, deviceID, executionID, actionResultCode, m)
	} else if !shouldRetry {
		d.recordScriptOutcome(ctx, deviceID, executionID, state, result, m)
	}
}

// completionIdentity reads the authoritative steward ID and the execution ID from
// a terminal event. ok is false (after logging) when either is missing.
func (d *Dispatcher) completionIdentity(event *controlplaneTypes.Event) (deviceID, executionID string, ok bool) {
	// StewardID is set by the control plane from the mTLS peer certificate.
	deviceID = event.StewardID
	if deviceID == "" {
		d.logger.Warn("Received script terminal event with empty steward_id — ignoring",
			"event_type", string(event.Type))
		return "", "", false
	}

	if event.Details != nil {
		executionID, _ = event.Details["execution_id"].(string)
	}
	if executionID == "" {
		d.logger.Warn("Received script terminal event with no execution_id",
			"event_type", string(event.Type),
			"device_id", logging.SanitizeLogValue(deviceID))
		return "", "", false
	}
	return deviceID, executionID, true
}

// answersUnqueuedRemoval reports whether event names steward.remove as the command it
// answers and no active queue entry is for that command, as when it never went through the queue: the removal service sends it and records it.
func (d *Dispatcher) answersUnqueuedRemoval(event *controlplaneTypes.Event, deviceID, executionID string) bool {
	if verb, _ := event.Details["verb"].(string); verb != "steward.remove" {
		return false
	}
	active, err := d.queue.ActiveEntryState(deviceID, executionID)
	return err == nil && active == ""
}

// completionState decides the completion state. A command_failed event is always
// terminal-failed. A script_completed event is failed only when the exit code is
// non-zero.
func completionState(event *controlplaneTypes.Event, commandFailed bool) script.QueueState {
	if commandFailed {
		return script.QueueStateFailed
	}
	if event.Details != nil {
		if exitCode, ok := event.Details["exit_code"].(float64); ok && exitCode != 0 {
			return script.QueueStateFailed
		}
	}
	return script.QueueStateCompleted
}

// completionResult builds the execution result from the event details, or nil when
// the event carries none. Output above the controller ceiling is dropped.
func (d *Dispatcher) completionResult(event *controlplaneTypes.Event, commandFailed bool, deviceID, executionID string) *script.ExecutionResult {
	if event.Details == nil {
		return nil
	}
	result := &script.ExecutionResult{}
	if ec, ok := event.Details["exit_code"].(float64); ok {
		result.ExitCode = int(ec)
	}
	result.Stdout, result.Stderr = completionOutput(event.Details, commandFailed)
	if durMs, ok := event.Details["duration_ms"].(float64); ok {
		result.Duration = time.Duration(durMs) * time.Millisecond
	}

	// 4 MB controller ceiling: defense-in-depth against a compromised or buggy steward
	// bypassing the steward-side 1 MB cap (Issue #1978). Drop oversized output rather
	// than storing unbounded data. The steward-side cap (1 MB) should prevent this from
	// triggering under normal operation.
	const controllerOutputCapBytes = 4 * 1024 * 1024
	if len(result.Stdout)+len(result.Stderr) > controllerOutputCapBytes {
		d.logger.Error("Execution output exceeds 4 MB controller ceiling; dropping output",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(executionID),
			"stdout_bytes", len(result.Stdout),
			"stderr_bytes", len(result.Stderr))
		result.Stdout = ""
		result.Stderr = ""
	}
	return result
}

// completionOutput picks stdout and stderr from the event details. It prefers the
// full capped stdout/stderr keys (Issue #1978: steward now sends up to 1 MB under
// the "stdout"/"stderr" keys) and falls back to stdout_preview/stderr_preview
// (4 KB) for compatibility with older stewards that only send preview keys.
func completionOutput(details map[string]interface{}, commandFailed bool) (stdout, stderr string) {
	if s, ok := details["stdout"].(string); ok {
		stdout = s
	} else if s, ok := details["stdout_preview"].(string); ok {
		stdout = s
	}
	if s, ok := details["stderr"].(string); ok {
		stderr = s
	} else if s, ok := details["stderr_preview"].(string); ok {
		stderr = s
	}
	// On a command_failed event there is no result; surface the error string
	// as stderr so the CLI shows why the execution failed.
	if commandFailed && stderr == "" {
		if errStr, ok := details["error"].(string); ok {
			stderr = errStr
		}
	}
	return stdout, stderr
}

// captureCompletionMeta reads the run-tracking metadata of the active queue entry
// for executionID on deviceID. Without it the outcome cannot be recorded on the run.
func (d *Dispatcher) captureCompletionMeta(deviceID, executionID string) completionMeta {
	var m completionMeta
	qe, err := d.queue.ActiveExecution(deviceID, executionID)
	if err != nil {
		d.logger.Error("Failed to read the queue entry of a finished execution; its run is not updated",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(executionID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
	if qe == nil || qe.Metadata == nil {
		return m
	}
	m.runID, _ = qe.Metadata["workflow_run_id"].(string)
	m.jobID, _ = qe.Metadata["job_id"].(string)
	m.isIdempotent, _ = qe.Metadata["idempotent"].(bool)
	m.retryCount = metaInt(qe.Metadata["retry_count"])
	m.isAction = script.IsStewardAction(qe.Kind)
	m.personRun = isPersonRun(qe)
	m.actionTenantID, _ = qe.Metadata["tenant_id"].(string)
	m.actionCreatedBy, _ = qe.Metadata["created_by"].(string)
	m.origQE = qe
	return m
}

// requeueIdempotent re-queues the idempotent execution with an incremented retry
// count. The run/job tracking record is NOT advanced yet — it will be updated
// when the retry completes (success or second failure). The job does record the
// retry's execution id, so that the expiry sweep finds the retry's queue entry.
// It reports false when no retry will run, for instance because another run's
// identical execution is queued: the reported failure is then the job's outcome.
func (d *Dispatcher) requeueIdempotent(ctx context.Context, deviceID string, m completionMeta) bool {
	if m.origQE == nil {
		return false
	}
	retryQE := m.origQE.RetryCopy(uuid.New().String())
	retryQE.Metadata["retry_count"] = m.retryCount + 1
	if err := d.queue.QueueExecution(deviceID, retryQE); err != nil {
		d.logger.Error("Failed to re-queue idempotent execution after failure",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(retryQE.ExecutionID),
			"error", logging.SanitizeLogValue(err.Error()))
		// The failed execution's own entry can still be active (its acknowledgement
		// failed): it is sent again and reports the outcome.
		active, stateErr := d.queue.ActiveEntryState(deviceID, m.origQE.ExecutionID)
		return stateErr == nil && active != ""
	}
	d.logger.Info("Re-queued idempotent execution after failure",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(retryQE.ExecutionID))
	d.recordRetry(ctx, retryQE.ExecutionID, m)
	return true
}

// recordRetry records the retry's execution id on its run job. A failure is
// logged and leaves the retry queued.
func (d *Dispatcher) recordRetry(ctx context.Context, executionID string, m completionMeta) {
	if d.runSink == nil || m.runID == "" || m.jobID == "" {
		return
	}
	if err := d.runSink.RecordJobRetry(ctx, m.runID, m.jobID, executionID); err != nil {
		d.logger.Warn("Failed to record the retry execution on its job",
			"run_id", logging.SanitizeLogValue(m.runID),
			"job_id", logging.SanitizeLogValue(m.jobID),
			"execution_id", logging.SanitizeLogValue(executionID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// recordActionOutcome records a steward action's result code in the run store and
// audits the completion.
func (d *Dispatcher) recordActionOutcome(ctx context.Context, deviceID, executionID, actionResultCode string, m completionMeta) {
	if err := d.runSink.RecordActionResult(ctx, m.runID, m.jobID, executionID, actionResultCode); err != nil {
		code := script.NormalizeActionResultCode(actionResultCode)
		exitCode := 0
		if code != "ok" {
			exitCode = 1
		}
		late := LateResultIgnored{
			RunID: m.runID, JobID: m.jobID, ExecutionID: executionID, DeviceID: deviceID,
			TenantID: m.actionTenantID, CreatedBy: m.actionCreatedBy, Kind: "steward_action",
			ReportedStatus: reportedStatus(code != "ok"), ReportedExitCode: exitCode, ReportedResultCode: code,
		}
		if !d.handleLateResult(ctx, err, late) {
			d.logger.Error("Failed to record steward action result in run store",
				"device_id", logging.SanitizeLogValue(deviceID),
				"execution_id", logging.SanitizeLogValue(executionID),
				"run_id", logging.SanitizeLogValue(m.runID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
	} else if d.actionAudit != nil && m.origQE != nil && m.origQE.Action != nil {
		d.actionAudit.RecordActionCompleted(ctx, ExpiredActionJob{
			RunID: m.runID, JobID: m.jobID, DeviceID: deviceID, ExecutionID: executionID,
			TenantID: m.actionTenantID, CreatedBy: m.actionCreatedBy, Action: *m.origQE.Action,
			ResultCode: script.NormalizeActionResultCode(actionResultCode), At: time.Now().UTC(),
		})
	}
}

// recordScriptOutcome records a script execution's terminal result in the run store.
func (d *Dispatcher) recordScriptOutcome(ctx context.Context, deviceID, executionID string, state script.QueueState, result *script.ExecutionResult, m completionMeta) {
	var output, stderr string
	var exitCode int
	if result != nil {
		output = result.Stdout
		stderr = result.Stderr
		exitCode = result.ExitCode
	}
	// The job is still pending: decide whether this result came from a command
	// sent without the script's API access before the result closes it. A
	// failure is logged and keeps the mark the job had, which no send sets.
	if err := d.runSink.SettleJobAPIAccess(ctx, m.runID, m.jobID, m.ranCommand); err != nil {
		d.logger.Warn("Failed to settle the API access record of a job",
			"run_id", logging.SanitizeLogValue(m.runID),
			"job_id", logging.SanitizeLogValue(m.jobID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
	if err := d.runSink.RecordJobResult(ctx, m.runID, m.jobID, executionID,
		state == script.QueueStateFailed, output, stderr, exitCode); err != nil {
		late := LateResultIgnored{
			RunID: m.runID, JobID: m.jobID, ExecutionID: executionID, DeviceID: deviceID,
			TenantID: m.actionTenantID, CreatedBy: m.actionCreatedBy, Kind: "script",
			ReportedStatus: reportedStatus(state == script.QueueStateFailed), ReportedExitCode: exitCode,
		}
		if !d.handleLateResult(ctx, err, late) {
			d.logger.Error("Failed to record job completion in run store",
				"device_id", logging.SanitizeLogValue(deviceID),
				"execution_id", logging.SanitizeLogValue(executionID),
				"run_id", logging.SanitizeLogValue(m.runID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
}

// finishCompletion ends the device's relay grant of the execution, releases the
// per-device lock when that execution holds it and triggers dispatch of the
// device's next queued execution.
func (d *Dispatcher) finishCompletion(executionID, deviceID string) {
	// Issue #1675: end the relay grant on execution completion so further relay
	// requests return 403. Best-effort — a failure must not stall dispatch.
	d.endGrant(deviceID, executionID, grantEndFinal)

	// Release the per-device lock only for the execution holding it. A
	// completion naming another execution id (made up, or one whose lock was
	// already swept) must not free the slot of the running execution: that
	// would let its dispatched entry be sent again.
	d.releaseDeviceIfExecution(deviceID, executionID)

	// Immediately try to dispatch the next queued execution for this device.
	// Use d.ctx (not the subscription ctx) so the goroutine exits on Stop.
	if d.tryAdd() {
		go func() {
			defer d.wg.Done()
			d.dispatchForDevice(d.ctx, deviceID)
		}()
	}
}

// extractMetaStringSlice extracts a []string value from a metadata map.
// Handles []interface{} (JSON-decoded) and []string (direct).
func extractMetaStringSlice(meta map[string]interface{}, key string) []string {
	return script.MetaStringSlice(meta, key)
}

// Steward-action dispatch and expiry (Issue #4625).

// actionProofKeys are the operator-envelope credential keys of a steward action.
// An action must carry a complete X.509 or WebAuthn credential to be sent.
var (
	actionX509Keys     = []string{"signature_algorithm", "signature_value", "signature_public_key"}
	actionWebAuthnKeys = []string{"webauthn_authenticator_data", "webauthn_client_data_json", "webauthn_signature", "webauthn_credential_id"}
	// actionEnvelopeKeys are forwarded byte for byte from the entry metadata:
	// the credential keys plus the manifest, nonce and expiry the steward needs to
	// verify them. The controller never re-signs or strips them.
	actionEnvelopeKeys = append(append(append([]string{}, actionX509Keys...), actionWebAuthnKeys...),
		"webauthn_manifest", "nonce", "expires_at")
)

const jobStatusDispatched = "dispatched"

// hasOperatorProof reports whether meta carries a complete operator credential.
func hasOperatorProof(meta map[string]interface{}) bool {
	complete := func(keys []string) bool {
		for _, key := range keys {
			if v, _ := meta[key].(string); v == "" {
				return false
			}
		}
		return true
	}
	return complete(actionX509Keys) || complete(actionWebAuthnKeys)
}

// dispatchStewardAction delivers one steward-action entry. The caller holds the
// device lock and has already moved the entry to dispatched.
//
// With a run sink the job must first win the pending → dispatched compare-and-set:
// an action the expiry sweep already closed is never sent, and one already
// dispatched is never sent twice. An entry without a complete operator
// credential is never sent; its job ends failed. The lock stays held until the
// steward reports (or the lock sweep frees it after the action's timeout).
func (d *Dispatcher) dispatchStewardAction(ctx context.Context, deviceID string, exec *script.QueuedExecution) {
	timeout := exec.Timeout
	if timeout <= 0 {
		timeout = script.StewardActionTimeout
	}
	d.setLockExecutionTTL(deviceID, exec.ExecutionID, timeout)

	runID, _ := exec.Metadata["workflow_run_id"].(string)
	jobID, _ := exec.Metadata["job_id"].(string)
	tracked := d.runSink != nil && runID != "" && jobID != ""

	if tracked && !d.claimStewardAction(ctx, deviceID, exec, runID, jobID) {
		return
	}

	if !hasOperatorProof(exec.Metadata) {
		d.failStewardAction(ctx, deviceID, exec, tracked, "steward action has no operator proof")
		d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
		return
	}

	if d.refuseStewardAction(ctx, deviceID, exec, tracked) {
		return
	}

	if err := d.sendStewardAction(ctx, deviceID, exec); err != nil {
		d.abortStewardActionSend(ctx, deviceID, exec, tracked, err)
	}
}

// abortStewardActionSend ends a steward action whose send failed. A lockdown
// refusal ends it as refused; an unavailable lockdown status and any other
// failure end it as failed.
//
// An action that lost the device slot before its send was ended by a cancel or a
// sweep, which records its outcome.
func (d *Dispatcher) abortStewardActionSend(ctx context.Context, deviceID string, exec *script.QueuedExecution, tracked bool, err error) {
	if errors.Is(err, errExecutionNotDispatched) {
		d.logNotDispatched(deviceID, exec)
		return
	}
	if errors.Is(err, controlplaneInterfaces.ErrStewardLockedDown) {
		d.refuseLockedDown(ctx, deviceID, exec)
		return
	}
	if errors.Is(err, controlplaneInterfaces.ErrStewardStatusUnavailable) {
		d.failStewardActionStatusUnavailable(ctx, deviceID, exec, tracked, err)
		return
	}
	d.failStewardAction(ctx, deviceID, exec, tracked, "failed to send steward_action command")
	d.logger.Error("Failed to send steward_action command",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
		"error", logging.SanitizeLogValue(err.Error()))
	d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
}

// failStewardActionStatusUnavailable ends a steward action that was not sent
// because the steward's lockdown status could not be established: the job
// records result "failed" and the device slot is freed.
func (d *Dispatcher) failStewardActionStatusUnavailable(ctx context.Context, deviceID string, exec *script.QueuedExecution, tracked bool, err error) {
	d.logStatusUnavailable(deviceID, exec, err)
	d.failStewardAction(ctx, deviceID, exec, tracked, statusUnavailableReason)
	d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
}

// refuseStewardAction applies the gates that end a steward action before it is
// signed or sent, and reports whether one did: the lockdown gate (a refusal for a
// locked steward, a failure when its status cannot be established), then the
// check that the target's connection handles steward actions at all.
func (d *Dispatcher) refuseStewardAction(ctx context.Context, deviceID string, exec *script.QueuedExecution, tracked bool) bool {
	refused, err := d.refusesLockedDown(ctx, deviceID, controlplaneTypes.CommandStewardAction)
	if err != nil {
		d.failStewardActionStatusUnavailable(ctx, deviceID, exec, tracked, err)
		return true
	}
	if refused {
		d.refuseLockedDown(ctx, deviceID, exec)
		return true
	}
	if !controlplaneTypes.PeerSupportsCommandType(ctx, d.signingVersions, deviceID, controlplaneTypes.CommandStewardAction) {
		d.refuseUnsupported(ctx, deviceID, exec)
		return true
	}
	return false
}

// claimStewardAction wins the job's pending -> dispatched compare-and-set and
// reports whether the action may be sent. On false the device slot has been
// released: a claim error leaves the entry dispatched for the next cycle, an
// already-dispatched job is never sent twice, and a closed job's entry is
// removed so it is never sent.
func (d *Dispatcher) claimStewardAction(ctx context.Context, deviceID string, exec *script.QueuedExecution, runID, jobID string) bool {
	claimed, status, err := d.runSink.ClaimActionDispatch(ctx, runID, jobID, time.Now().UTC())
	switch {
	case err != nil:
		// The entry stays dispatched and is returned again on the next cycle.
		d.logger.Error("Failed to claim steward action for dispatch",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
			"error", logging.SanitizeLogValue(err.Error()))
		d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
		return false
	case !claimed && status == jobStatusDispatched:
		// Already sent: the steward rejects a replayed nonce, and the sweep
		// reports no_result if it never answers. The entry is kept so a late
		// result can still be linked to its job.
		d.logger.Warn("Steward action already sent; not re-sending",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(exec.ExecutionID))
		d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
		return false
	case !claimed:
		// Closed (expired or cancelled) before delivery: never send it.
		d.logger.Warn("Steward action job is closed; not sending",
			"device_id", logging.SanitizeLogValue(deviceID),
			"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
			"job_status", logging.SanitizeLogValue(status))
		_ = d.queue.CancelExecution(deviceID, exec.ExecutionID) //nolint:errcheck // entry may already be gone
		d.releaseDeviceIfExecution(deviceID, exec.ExecutionID)
		return false
	}
	return true
}

// reportedStatus names the outcome a result reported.
func reportedStatus(failed bool) string {
	if failed {
		return "failed"
	}
	return "completed"
}

// handleLateResult logs and audits a result the run store refused because the job
// was already terminal. It reports whether err was that case; the caller must not
// treat it as a dispatch failure.
func (d *Dispatcher) handleLateResult(ctx context.Context, err error, late LateResultIgnored) bool {
	if !errors.Is(err, script.ErrJobAlreadyTerminal) {
		return false
	}
	var terminal *script.JobAlreadyTerminalError
	if errors.As(err, &terminal) {
		late.RecordedStatus = terminal.Status
	}
	d.logger.Warn("Ignoring late result for a job that is already terminal",
		"device_id", logging.SanitizeLogValue(late.DeviceID),
		"execution_id", logging.SanitizeLogValue(late.ExecutionID),
		"job_id", logging.SanitizeLogValue(late.JobID),
		"run_id", logging.SanitizeLogValue(late.RunID),
		"recorded_status", logging.SanitizeLogValue(late.RecordedStatus))
	if d.actionAudit != nil {
		late.At = time.Now().UTC()
		d.actionAudit.RecordLateResultIgnored(ctx, late)
	}
	return true
}

// failStewardAction ends an action that cannot be delivered: the job records
// result "failed" and the queue entry is acknowledged failed.
func (d *Dispatcher) failStewardAction(ctx context.Context, deviceID string, exec *script.QueuedExecution, tracked bool, reason string) {
	d.logger.Error("Steward action not delivered",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
		"reason", reason)
	if tracked {
		runID, _ := exec.Metadata["workflow_run_id"].(string)
		jobID, _ := exec.Metadata["job_id"].(string)
		if err := d.runSink.RecordActionResult(ctx, runID, jobID, exec.ExecutionID, "failed"); err != nil {
			tenantID, _ := exec.Metadata["tenant_id"].(string)
			createdBy, _ := exec.Metadata["created_by"].(string)
			late := LateResultIgnored{
				RunID: runID, JobID: jobID, ExecutionID: exec.ExecutionID, DeviceID: deviceID,
				TenantID: tenantID, CreatedBy: createdBy, Kind: "steward_action",
				ReportedStatus: reportedStatus(true), ReportedExitCode: 1, ReportedResultCode: "failed",
			}
			if !d.handleLateResult(ctx, err, late) {
				d.logger.Error("Failed to record undelivered steward action",
					"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
					"error", logging.SanitizeLogValue(err.Error()))
			}
		}
	}
	if err := d.queue.AcknowledgeCompletion(exec.ExecutionID, deviceID, script.QueueStateFailed,
		&script.ExecutionResult{ExitCode: 1, Stderr: reason}); err != nil {
		d.logger.Warn("Failed to acknowledge undelivered steward action",
			"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// sendStewardAction builds and transmits a CommandStewardAction. It is the
// sibling of sendScriptCommand for actions: the params are the action itself plus the
// operator envelope exactly as stored on the entry, the outer command is signed
// by the same signer and fencing term as every controller command, and there is
// no script, relay grant or signed-ad-hoc rule.
func (d *Dispatcher) sendStewardAction(ctx context.Context, deviceID string, exec *script.QueuedExecution) error {
	spec := exec.Action
	if spec == nil {
		return fmt.Errorf("steward action entry %s has no action", exec.ExecutionID)
	}
	parameters := spec.Parameters
	if parameters == nil {
		parameters = map[string]string{}
	}
	params := map[string]interface{}{
		"execution_id": exec.ExecutionID,
		"verb":         spec.Verb,
		"target":       map[string]string{"kind": spec.TargetKind, "name": spec.TargetName},
		"parameters":   parameters,
	}
	for _, key := range actionEnvelopeKeys {
		if value, ok := exec.Metadata[key].(string); ok && value != "" {
			params[key] = value
		}
	}
	if targets := extractMetaStringSlice(exec.Metadata, "targets"); len(targets) > 0 {
		params["targets"] = targets
	}

	cmd := &controlplaneTypes.Command{
		ID:        uuid.New().String(),
		Type:      controlplaneTypes.CommandStewardAction,
		StewardID: deviceID,
		Timestamp: time.Now(),
		Params:    params,
		Term:      d.currentTerm(),
	}
	signed, err := d.signCommand(cmd)
	if err != nil {
		return err
	}
	if err := d.sendIfHeld(ctx, signed, d.holdsDevice(deviceID, exec.ExecutionID)); err != nil {
		return err
	}

	d.logger.Info("Sent steward_action command",
		"device_id", logging.SanitizeLogValue(deviceID),
		"execution_id", logging.SanitizeLogValue(exec.ExecutionID),
		"verb", logging.SanitizeLogValue(spec.Verb))
	return nil
}

// stewardActionResultCode reads the result code from a completion event. A
// command_failed event, or a result with neither a code nor a zero exit code, is
// "failed". The run manager bounds the code to its known set when recording it.
func stewardActionResultCode(event *controlplaneTypes.Event, commandFailed bool) string {
	if commandFailed {
		return "failed"
	}
	if code, _ := event.Details["result_code"].(string); code != "" {
		return code
	}
	switch exit := event.Details["exit_code"].(type) {
	case float64:
		if exit == 0 {
			return "ok"
		}
	case int:
		if exit == 0 {
			return "ok"
		}
	}
	return "failed"
}

// sweepActionJobs closes the jobs that will never report: steward-action jobs,
// which it also audits, and tracked script jobs. It then finishes the runs whose
// jobs have all ended. Every node runs this on its
// poll loop; the run store's compare-and-set returns a closed job to exactly one
// caller, so each is logged and audited exactly once.
func (d *Dispatcher) sweepActionJobs(ctx context.Context) {
	d.sweepActionJobsAt(ctx, time.Now().UTC())
}

// sweepActionJobsAt is sweepActionJobs evaluated at now.
func (d *Dispatcher) sweepActionJobsAt(ctx context.Context, now time.Time) {
	if d.runSink == nil {
		return
	}
	d.expireStewardActionJobs(ctx, now)
	d.expireScriptJobs(ctx, now)
	if err := d.runSink.FinishRuns(ctx, now); err != nil {
		d.logger.Error("Failed to finish runs whose jobs have all ended",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// expireStewardActionJobs is the steward-action part of the sweep.
func (d *Dispatcher) expireStewardActionJobs(ctx context.Context, now time.Time) {
	closed, err := d.runSink.ExpireActionJobs(ctx, now)
	if err != nil {
		d.logger.Error("Steward action expiry sweep failed",
			"error", logging.SanitizeLogValue(err.Error()))
	}
	for _, job := range closed {
		d.logger.Warn("Steward action closed without a result",
			"event", "steward_action_"+job.ResultCode,
			"device_id", logging.SanitizeLogValue(job.DeviceID),
			"execution_id", logging.SanitizeLogValue(job.ExecutionID),
			"run_id", logging.SanitizeLogValue(job.RunID),
			"verb", logging.SanitizeLogValue(job.Action.Verb),
			"detail", job.Detail)
		if d.actionAudit != nil {
			d.actionAudit.RecordActionExpired(ctx, job)
		}
	}
}

// expireScriptJobs is the script job part of the sweep. The log carries
// identifiers only, never command text or output.
func (d *Dispatcher) expireScriptJobs(ctx context.Context, now time.Time) {
	closed, err := d.runSink.ExpireScriptJobs(ctx, now)
	if err != nil {
		d.logger.Error("Script job expiry sweep failed",
			"error", logging.SanitizeLogValue(err.Error()))
	}
	for _, job := range closed {
		d.logger.Warn("Script job closed without a result",
			"event", "script_job_"+job.ResultCode,
			"device_id", logging.SanitizeLogValue(job.DeviceID),
			"execution_id", logging.SanitizeLogValue(job.ExecutionID),
			"run_id", logging.SanitizeLogValue(job.RunID),
			"job_id", logging.SanitizeLogValue(job.JobID),
			"detail", job.Detail)
	}
}
