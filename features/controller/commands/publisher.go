// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package commands provides command publishing for controller operations.
//
// This package implements the command publisher that sends commands
// to stewards via the ControlPlaneProvider abstraction (Story #198, Story #363).
//
// Story #919: Commands are now wrapped in SignedCommand before transmission.
// Every PublishCommand call signs the inner Command with the configured Signer.
package commands

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/health"
	"github.com/cfgis/cfgms/pkg/cache"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/signerchain"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// TermSource provides the current Raft term for command fencing (#3390, ADR-029 Decision 5).
// Accepted as an interface so the commands package does not import pkg/ha directly.
type TermSource interface {
	GetTerm() uint64
}

const (
	// MaxFenceRetries bounds how many times one command is re-sent after the
	// steward rejects it on its Raft-term fence (Issue #4866).
	MaxFenceRetries = 3

	// defaultFenceRetryDelay is the delay before a fence retry when
	// Config.FenceRetryDelay is zero.
	defaultFenceRetryDelay = 2 * time.Second

	// fenceAttemptTTL is how long a command's retry-attempt count is kept. It
	// only needs to outlive the retry sequence; it bounds memory for commands
	// whose sequence never reaches exhaustion.
	fenceAttemptTTL = 10 * time.Minute

	// fenceRetrySendTimeout bounds one retry send and its onSent write.
	fenceRetrySendTimeout = 30 * time.Second
)

// Publisher publishes commands to stewards via the ControlPlaneProvider.
type Publisher struct {
	mu sync.RWMutex

	// Control plane provider for command publishing (Story #363)
	controlPlane controlplaneInterfaces.ControlPlaneProvider

	// signer signs commands before transmission (Story #919).
	// When nil commands are sent without a signature (unsecured/transitional mode).
	signer signature.Signer

	// signerChains attaches the signer certificate chain at signing time (#5724).
	// Nil sends commands without a chain.
	signerChains *signerchain.SignerChainBuilder

	// termSource stamps the current Raft term onto outbound commands (#3390).
	// When nil the term field is zero (pre-fencing behaviour).
	termSource TermSource

	// signingVersions chooses the signing payload version per steward
	// connection. Nil signs every command over v2.
	signingVersions controlplaneTypes.SigningVersionSource

	// Command tracking
	pending map[string]*pendingCommand

	// Logger
	logger logging.Logger

	// signals records send outcomes and completion latency. Nil records
	// nothing. Guarded by mu.
	signals *Signals

	// Fence retry state (Issue #4866), guarded by mu.
	fenceRetryDelay time.Duration
	fenceAttempts   *cache.Cache
	fenceTimers     map[*time.Timer]struct{}
	stopped         bool
}

// pendingCommand tracks a command awaiting response.
type pendingCommand struct {
	CommandID   string
	StewardID   string
	Type        controlplaneTypes.CommandType
	SentAt      time.Time
	Timeout     time.Duration
	OnComplete  func(event *controlplaneTypes.Event)
	OnTimeout   func()
	cancelTimer *time.Timer
}

// Config holds command publisher configuration.
type Config struct {
	// ControlPlane is the control plane provider for command publishing (Story #363)
	ControlPlane controlplaneInterfaces.ControlPlaneProvider

	// Signer signs each command before transmission (Story #919).
	// When nil, commands are sent unsigned.
	Signer signature.Signer

	// SignerChains attaches the signer certificate chain to each signed command
	// so a locked-down steward can verify it. Nil sends commands without a chain.
	SignerChains *signerchain.SignerChainBuilder

	// TermSource stamps the current Raft term onto every outbound command (#3390).
	// When nil the term field is zero (pre-fencing behaviour).
	TermSource TermSource

	// SigningVersions chooses the signing payload version for each command from
	// the target steward's connection: v1 for a steward on the floor profile, v2
	// for every other. Nil signs every command over v2.
	SigningVersions controlplaneTypes.SigningVersionSource

	// FenceRetryDelay is the delay before a fence-rejected command is re-sent
	// (Issue #4866). Defaults to 2 seconds when zero.
	FenceRetryDelay time.Duration

	// Logger for command logging
	Logger logging.Logger
}

// New creates a new command publisher.
func New(cfg *Config) (*Publisher, error) {
	if cfg.ControlPlane == nil {
		return nil, fmt.Errorf("control plane provider is required")
	}
	if cfg.Logger == nil {
		return nil, fmt.Errorf("logger is required")
	}

	delay := cfg.FenceRetryDelay
	if delay <= 0 {
		delay = defaultFenceRetryDelay
	}

	return &Publisher{
		controlPlane:    cfg.ControlPlane,
		signer:          cfg.Signer,
		signerChains:    cfg.SignerChains,
		termSource:      cfg.TermSource,
		signingVersions: cfg.SigningVersions,
		pending:         make(map[string]*pendingCommand),
		logger:          cfg.Logger,
		fenceRetryDelay: delay,
		fenceAttempts: cache.NewCache(cache.CacheConfig{
			Name:            "fence-retry-attempts",
			MaxRuntimeItems: 10000,
			DefaultTTL:      fenceAttemptTTL,
			CleanupInterval: time.Minute,
			EvictionPolicy:  cache.EvictionLRU,
		}),
		fenceTimers: make(map[*time.Timer]struct{}),
	}, nil
}

// Command signal outcomes. Send outcomes are recorded where the command leaves
// the publisher; completion outcomes where its pending entry resolves.
const (
	OutcomeSent       = "sent"
	OutcomeSendFailed = "send_failed"
	OutcomeCompleted  = "completed"
	OutcomeFailed     = "failed"
	OutcomeTimeout    = "timeout"

	// commandTypeOther labels a command type outside the closed set below, so
	// series cardinality never depends on what a caller passes.
	commandTypeOther = "other"
)

// signalCommandTypes is the closed set of command types a signal may carry.
var signalCommandTypes = []controlplaneTypes.CommandType{
	controlplaneTypes.CommandSyncConfig,
	controlplaneTypes.CommandSyncDNA,
	controlplaneTypes.CommandReconnect,
	controlplaneTypes.CommandExecuteScript,
	controlplaneTypes.CommandRelayResponse,
	controlplaneTypes.CommandPushSigningCert,
	controlplaneTypes.CommandPushStewardBinary,
	controlplaneTypes.CommandOpenTerminal,
	controlplaneTypes.CommandStewardAction,
	controlplaneTypes.CommandObserveModules,
	controlplaneTypes.CommandAdvertiseTransportAddress,
}

// completionLatencyBuckets are upper bounds in seconds.
var completionLatencyBuckets = []float64{0.01, 0.05, 0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300}

// Signals records command send outcomes and completion latency into a health
// signal registry. Labels are the command type (a closed set; anything else is
// "other") and the outcome, never a command, steward or tenant identifier.
type Signals struct {
	sends       *health.Counter
	completions *health.Histogram
}

// NewSignals registers the command signals on reg. It fails if reg is nil or
// the metric names are already registered.
func NewSignals(reg *health.SignalRegistry) (*Signals, error) {
	if reg == nil {
		return nil, fmt.Errorf("signal registry is required")
	}
	types := []string{commandTypeOther}
	for _, t := range signalCommandTypes {
		types = append(types, string(t))
	}

	sends, err := reg.RegisterCounter("cfgms_command_send_total",
		"Commands handed to the control plane, by command type and send outcome.",
		map[string][]string{
			"command_type": types,
			"outcome":      {OutcomeSent, OutcomeSendFailed},
		})
	if err != nil {
		return nil, fmt.Errorf("register command send signal: %w", err)
	}
	completions, err := reg.RegisterHistogram("cfgms_command_completion_seconds",
		"Seconds from command send to a terminal steward event or timeout, by command type and outcome.",
		completionLatencyBuckets,
		map[string][]string{
			"command_type": types,
			"outcome":      {OutcomeCompleted, OutcomeFailed, OutcomeTimeout},
		})
	if err != nil {
		return nil, fmt.Errorf("register command completion signal: %w", err)
	}
	return &Signals{sends: sends, completions: completions}, nil
}

func signalCommandType(t controlplaneTypes.CommandType) string {
	for _, known := range signalCommandTypes {
		if t == known {
			return string(t)
		}
	}
	return commandTypeOther
}

// recordSend records a send outcome. A nil receiver records nothing. Labels are
// from closed sets, so a record error cannot occur and a metric must never
// affect command delivery.
func (s *Signals) recordSend(t controlplaneTypes.CommandType, outcome string) {
	if s == nil {
		return
	}
	_ = s.sends.Inc(map[string]string{"command_type": signalCommandType(t), "outcome": outcome})
}

// recordCompletion records the time since sentAt for a resolved command.
func (s *Signals) recordCompletion(t controlplaneTypes.CommandType, outcome string, sentAt time.Time) {
	if s == nil {
		return
	}
	_ = s.completions.Observe(time.Since(sentAt).Seconds(),
		map[string]string{"command_type": signalCommandType(t), "outcome": outcome})
}

// SetSignals sets the recorder for send outcomes and completion latency. A nil
// recorder records nothing.
func (p *Publisher) SetSignals(s *Signals) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.signals = s
}

func (p *Publisher) currentSignals() *Signals {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.signals
}

// RetryFenced schedules one re-send of a command the steward rejected on its
// term fence (Issue #4866). It only schedules: the send runs on a timer
// goroutine after FenceRetryDelay, through PublishCommandWithID under the same
// commandID, so the term is read again for that attempt. onSent, when non-nil,
// receives the 1-based attempt number and the send result.
//
// It returns true when a retry was scheduled. The call that would exceed
// MaxFenceRetries for commandID schedules nothing, clears the attempt count and
// returns false, as does a call on a stopped publisher.
func (p *Publisher) RetryFenced(commandID, stewardID string, cmdType controlplaneTypes.CommandType, params map[string]interface{}, onSent func(attempt int, err error)) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.stopped {
		return false
	}

	used := 0
	if v, ok := p.fenceAttempts.Get(commandID); ok {
		used, _ = v.(int)
	}
	if used >= MaxFenceRetries {
		p.fenceAttempts.Delete(commandID)
		return false
	}
	attempt := used + 1
	_ = p.fenceAttempts.Set(commandID, attempt, fenceAttemptTTL)

	var timer *time.Timer
	timer = time.AfterFunc(p.fenceRetryDelay, func() {
		p.mu.Lock()
		delete(p.fenceTimers, timer)
		stopped := p.stopped
		p.mu.Unlock()
		if stopped {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), fenceRetrySendTimeout)
		defer cancel()
		err := p.PublishCommandWithID(ctx, commandID, stewardID, cmdType, params)
		if err != nil {
			p.logger.Warn("Fence retry send failed",
				"command_id", logging.SanitizeLogValue(commandID),
				"attempt", attempt,
				"error", logging.SanitizeLogValue(err.Error()))
		}
		if onSent != nil {
			onSent(attempt, err)
		}
	})
	p.fenceTimers[timer] = struct{}{}
	return true
}

// currentTerm returns the Raft term from the configured TermSource, or 0 when none is set.
func (p *Publisher) currentTerm() uint64 {
	if p.termSource == nil {
		return 0
	}
	return p.termSource.GetTerm()
}

// ErrSignerChainUnavailable is matched (errors.Is) by the error a publish returns
// when the signer's certificate chain could not be built and so nothing was sent.
// A caller choosing among candidate signers can skip such a signer.
var ErrSignerChainUnavailable = errors.New("signer certificate chain unavailable")

// ErrCommandTypeUnsupportedByPeer is matched (errors.Is) by the error a publish
// returns when the target steward's connection does not handle the command's
// type, so nothing was signed or sent. It is a refusal by the controller, not a
// transport failure: retrying on the same connection cannot succeed.
var ErrCommandTypeUnsupportedByPeer = errors.New("command type not supported by the steward")

// checkPeerSupports returns an ErrCommandTypeUnsupportedByPeer error when the
// steward's connection is known not to handle cmdType. The answer comes from the
// same controller-held state the signing version does (the SigningVersions
// source, when it also answers command support); a type the controller does not
// know and a steward with no state pass.
func (p *Publisher) checkPeerSupports(ctx context.Context, stewardID string, cmdType controlplaneTypes.CommandType) error {
	if controlplaneTypes.PeerSupportsCommandType(ctx, p.signingVersions, stewardID, cmdType) {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrCommandTypeUnsupportedByPeer, string(cmdType))
}

// signerChainError carries the chain builder's own message and matches
// ErrSignerChainUnavailable.
type signerChainError struct{ err error }

func (e *signerChainError) Error() string { return e.err.Error() }

func (e *signerChainError) Unwrap() error { return e.err }

func (e *signerChainError) Is(target error) bool { return target == ErrSignerChainUnavailable }

// signCommandWith wraps cmd in a SignedCommand, signing with the provided signer when
// non-nil. The payload version follows the target steward's connection
// (controlplaneTypes.SignCommandForSteward, the same path the dispatcher and relay
// handler use): v1 for a floor-profile connection, v2 otherwise. Every publish
// path, including a re-send of a queued command, comes through here, so a replayed
// command is signed again for the connection it is sent on.
func (p *Publisher) signCommandWith(ctx context.Context, cmd *controlplaneTypes.Command, signer signature.Signer, explicit bool) (*controlplaneTypes.SignedCommand, error) {
	sc, err := controlplaneTypes.SignCommandForSteward(ctx, p.signingVersions, cmd, signer)
	if err != nil {
		return nil, err
	}
	// The chain rides with the signed command and the gRPC provider strips it for
	// any steward that is not locked down. A chain that cannot be built fails the
	// command rather than letting it out unchained to a locked steward.
	attach := p.signerChains.Attach
	if explicit {
		// A caller-chosen signer is a rotating certificate signing a
		// push_signing_cert; its chain resolves regardless of the overlap window.
		attach = p.signerChains.AttachExplicit
	}
	if err := attach(sc, signer); err != nil {
		p.logger.Error("Signer certificate chain unavailable; command not sent",
			"command_type", string(cmd.Type),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, fmt.Errorf("attach signer chain: %w", &signerChainError{err: err})
	}
	return sc, nil
}

// signCommand wraps cmd in a SignedCommand using the publisher's configured signer.
func (p *Publisher) signCommand(ctx context.Context, cmd *controlplaneTypes.Command) (*controlplaneTypes.SignedCommand, error) {
	return p.signCommandWith(ctx, cmd, p.signer, false)
}

// PublishCommandWithSigner publishes a command signed with the provided signer instead
// of the publisher's configured signer. Used when push_signing_cert must be signed
// with the rotating (previous) cert so stewards can verify it before their trust set
// is updated (Issue #1844).
func (p *Publisher) PublishCommandWithSigner(ctx context.Context, stewardID string, cmdType controlplaneTypes.CommandType, params map[string]interface{}, signer signature.Signer) (string, error) {
	if err := p.checkPeerSupports(ctx, stewardID, cmdType); err != nil {
		return "", err
	}
	commandID := uuid.New().String()

	cmd := &controlplaneTypes.Command{
		ID:        commandID,
		Type:      cmdType,
		StewardID: stewardID,
		Timestamp: time.Now(),
		Params:    params,
		Term:      p.currentTerm(),
	}

	sc, err := p.signCommandWith(ctx, cmd, signer, true)
	if err != nil {
		return "", fmt.Errorf("failed to sign command: %w", err)
	}

	if err := p.controlPlane.SendCommand(ctx, sc); err != nil {
		p.currentSignals().recordSend(cmdType, OutcomeSendFailed)
		return "", fmt.Errorf("failed to send command: %w", err)
	}
	p.currentSignals().recordSend(cmdType, OutcomeSent)

	p.logger.Info("Sent command to steward",
		"command_id", commandID,
		"steward_id", logging.SanitizeLogValue(stewardID),
		"type", cmdType,
		"signed", sc.Signature != nil)

	return commandID, nil
}

// PublishCommand publishes a command to a specific steward.
// Story #363: Uses ControlPlaneProvider.SendCommand() for delivery.
// Story #919: Signs the command before transmission.
func (p *Publisher) PublishCommand(ctx context.Context, stewardID string, cmdType controlplaneTypes.CommandType, params map[string]interface{}) (string, error) {
	commandID := uuid.New().String()
	if err := p.PublishCommandWithID(ctx, commandID, stewardID, cmdType, params); err != nil {
		return "", err
	}
	return commandID, nil
}

// PublishCommandWithID publishes a command under a caller-supplied ID, so a
// delivery record and the command the steward receives share one identifier.
// A re-send under the same ID is dropped by the steward's replay cache.
// An empty commandID is an error and nothing is sent.
func (p *Publisher) PublishCommandWithID(ctx context.Context, commandID, stewardID string, cmdType controlplaneTypes.CommandType, params map[string]interface{}) error {
	if commandID == "" {
		return fmt.Errorf("command ID must not be empty")
	}
	if err := p.checkPeerSupports(ctx, stewardID, cmdType); err != nil {
		return err
	}

	cmd := &controlplaneTypes.Command{
		ID:        commandID,
		Type:      cmdType,
		StewardID: stewardID,
		Timestamp: time.Now(),
		Params:    params,
		Term:      p.currentTerm(),
	}

	sc, err := p.signCommand(ctx, cmd)
	if err != nil {
		return fmt.Errorf("failed to sign command: %w", err)
	}

	if err := p.controlPlane.SendCommand(ctx, sc); err != nil {
		p.currentSignals().recordSend(cmdType, OutcomeSendFailed)
		return fmt.Errorf("failed to send command: %w", err)
	}
	p.currentSignals().recordSend(cmdType, OutcomeSent)

	p.logger.Info("Sent command to steward",
		"command_id", logging.SanitizeLogValue(commandID),
		"steward_id", logging.SanitizeLogValue(stewardID),
		"type", cmdType,
		"signed", sc.Signature != nil)

	return nil
}

// PublishCommandWithCallback publishes a command and waits for completion event.
func (p *Publisher) PublishCommandWithCallback(
	ctx context.Context,
	stewardID string,
	cmdType controlplaneTypes.CommandType,
	params map[string]interface{},
	timeout time.Duration,
	onComplete func(event *controlplaneTypes.Event),
	onTimeout func(),
) (string, error) {
	commandID, err := p.PublishCommand(ctx, stewardID, cmdType, params)
	if err != nil {
		return "", err
	}

	// Track pending command
	timer := time.AfterFunc(timeout, func() {
		p.handleCommandTimeout(commandID)
	})

	p.mu.Lock()
	p.pending[commandID] = &pendingCommand{
		CommandID:   commandID,
		StewardID:   stewardID,
		Type:        cmdType,
		SentAt:      time.Now(),
		Timeout:     timeout,
		OnComplete:  onComplete,
		OnTimeout:   onTimeout,
		cancelTimer: timer,
	}
	p.mu.Unlock()

	return commandID, nil
}

// PublishCommandWithSignerAndCallback is PublishCommandWithCallback signing with
// a caller-supplied signer instead of the publisher default (Issue #4797). The
// signing-cert migration needs it: the key a steward trusts is not the
// publisher's, and the next step may be sent only once the previous one has
// completed.
//
// The pending entry and its timer are registered before the command is sent. A
// steward completion event can reach HandleEventUpdate before SendCommand
// returns, and an entry registered afterwards would miss it. The entry is
// cancelled when the send fails, so neither callback fires for a command that
// never left. A nil signer sends the command unsigned, as PublishCommandWithSigner does.
func (p *Publisher) PublishCommandWithSignerAndCallback(
	ctx context.Context,
	stewardID string,
	cmdType controlplaneTypes.CommandType,
	params map[string]interface{},
	signer signature.Signer,
	timeout time.Duration,
	onComplete func(event *controlplaneTypes.Event),
	onTimeout func(),
) (string, error) {
	if err := p.checkPeerSupports(ctx, stewardID, cmdType); err != nil {
		return "", err
	}
	commandID := uuid.New().String()

	cmd := &controlplaneTypes.Command{
		ID:        commandID,
		Type:      cmdType,
		StewardID: stewardID,
		Timestamp: time.Now(),
		Params:    params,
		Term:      p.currentTerm(),
	}

	sc, err := p.signCommandWith(ctx, cmd, signer, true)
	if err != nil {
		return "", fmt.Errorf("failed to sign command: %w", err)
	}

	pending := &pendingCommand{
		CommandID:  commandID,
		StewardID:  stewardID,
		Type:       cmdType,
		SentAt:     time.Now(),
		Timeout:    timeout,
		OnComplete: onComplete,
		OnTimeout:  onTimeout,
	}
	p.mu.Lock()
	p.pending[commandID] = pending
	pending.cancelTimer = time.AfterFunc(timeout, func() {
		p.handleCommandTimeout(commandID)
	})
	p.mu.Unlock()

	if err := p.controlPlane.SendCommand(ctx, sc); err != nil {
		p.mu.Lock()
		if _, exists := p.pending[commandID]; exists {
			delete(p.pending, commandID)
			pending.cancelTimer.Stop()
		}
		p.mu.Unlock()
		p.currentSignals().recordSend(cmdType, OutcomeSendFailed)
		return "", fmt.Errorf("failed to send command: %w", err)
	}
	p.currentSignals().recordSend(cmdType, OutcomeSent)

	p.logger.Info("Sent command to steward",
		"command_id", commandID,
		"steward_id", logging.SanitizeLogValue(stewardID),
		"type", cmdType,
		"signed", sc.Signature != nil)

	return commandID, nil
}

// HandleEventUpdate processes an event from a steward via the ControlPlaneProvider.
// Story #363: Replaces HandleStatusUpdate via ControlPlaneProvider events.
//
// Only a terminal event (command_completed or command_failed) settles a pending
// command: its OnComplete runs once, with that event. command_received is logged
// and changes nothing, so the timeout stays armed for a steward that
// acknowledges a command and never finishes it.
func (p *Publisher) HandleEventUpdate(ctx context.Context, event *controlplaneTypes.Event) error {
	if pending, signals, outcome := p.settlePending(event); pending != nil {
		signals.recordCompletion(pending.Type, outcome, pending.SentAt)

		if pending.OnComplete != nil {
			pending.OnComplete(event)
		}
	}

	// Log event
	p.logger.Info("Received event from steward",
		"steward_id", logging.SanitizeLogValue(event.StewardID),
		"event_type", logging.SanitizeLogValue(string(event.Type)),
		"command_id", logging.SanitizeLogValue(event.CommandID))

	return nil
}

// settlePending deletes the entry under the lock, as handleCommandTimeout does,
// so at most one of OnComplete and OnTimeout runs for a command, and only once.
func (p *Publisher) settlePending(event *controlplaneTypes.Event) (*pendingCommand, *Signals, string) {
	outcome := terminalOutcome(event.Type)
	if event.CommandID == "" || outcome == "" {
		return nil, nil, ""
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	pending, exists := p.pending[event.CommandID]
	if !exists {
		return nil, nil, ""
	}
	delete(p.pending, event.CommandID)
	if pending.cancelTimer != nil {
		pending.cancelTimer.Stop()
	}
	return pending, p.signals, outcome
}

func terminalOutcome(eventType controlplaneTypes.EventType) string {
	switch eventType {
	case controlplaneTypes.EventCommandCompleted:
		return OutcomeCompleted
	case controlplaneTypes.EventCommandFailed:
		return OutcomeFailed
	}
	return ""
}

// handleCommandTimeout handles command timeout.
func (p *Publisher) handleCommandTimeout(commandID string) {
	p.mu.Lock()
	pending, exists := p.pending[commandID]
	if exists {
		delete(p.pending, commandID)
	}
	p.mu.Unlock()

	if exists {
		p.currentSignals().recordCompletion(pending.Type, OutcomeTimeout, pending.SentAt)
		p.logger.Warn("Command timed out",
			"command_id", commandID,
			"steward_id", logging.SanitizeLogValue(pending.StewardID),
			"type", pending.Type,
			"timeout", pending.Timeout)

		if pending.OnTimeout != nil {
			pending.OnTimeout()
		}
	}
}

// Start subscribes to event updates from all stewards via ControlPlaneProvider.
// Story #363: Uses SubscribeEvents() via ControlPlaneProvider.
func (p *Publisher) Start(ctx context.Context) error {
	// Subscribe to command-related events from stewards
	// Filter for command completion/failure events
	filter := &controlplaneTypes.EventFilter{
		EventTypes: []controlplaneTypes.EventType{
			controlplaneTypes.EventCommandReceived,
			controlplaneTypes.EventCommandCompleted,
			controlplaneTypes.EventCommandFailed,
		},
	}
	if err := p.controlPlane.SubscribeEvents(ctx, filter, p.HandleEventUpdate); err != nil {
		return fmt.Errorf("failed to subscribe to events: %w", err)
	}

	p.logger.Info("Command publisher started", "event_types", "command_received,command_completed,command_failed")
	return nil
}

// Stop cleans up pending commands.
// Story #363: Provider cleanup is handled by the provider's Stop method.
func (p *Publisher) Stop(ctx context.Context) error {
	// Cancel all pending command timers
	p.mu.Lock()
	for _, pending := range p.pending {
		if pending.cancelTimer != nil {
			pending.cancelTimer.Stop()
		}
	}
	p.pending = make(map[string]*pendingCommand)
	p.stopped = true
	for t := range p.fenceTimers {
		t.Stop()
	}
	p.fenceTimers = make(map[*time.Timer]struct{})
	p.mu.Unlock()

	p.fenceAttempts.Close()

	p.logger.Info("Command publisher stopped")
	return nil
}

// GetPendingCommands returns a list of pending command IDs.
func (p *Publisher) GetPendingCommands() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()

	commands := make([]string, 0, len(p.pending))
	for cmdID := range p.pending {
		commands = append(commands, cmdID)
	}

	return commands
}

// TriggerConfigSync sends a sync_config command to a steward.
func (p *Publisher) TriggerConfigSync(ctx context.Context, stewardID string) (string, error) {
	commandID, err := p.PublishCommand(ctx, stewardID, controlplaneTypes.CommandSyncConfig, nil)
	if err != nil {
		return "", fmt.Errorf("failed to trigger config sync: %w", err)
	}

	p.logger.Info("Triggered config sync",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"command_id", commandID)

	return commandID, nil
}

// TriggerConfigSyncWithID sends a sync_config command under a caller-supplied
// command ID (the delivery record ID).
func (p *Publisher) TriggerConfigSyncWithID(ctx context.Context, commandID, stewardID string) error {
	if err := p.PublishCommandWithID(ctx, commandID, stewardID, controlplaneTypes.CommandSyncConfig, nil); err != nil {
		return fmt.Errorf("failed to trigger config sync: %w", err)
	}

	p.logger.Info("Triggered config sync",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"command_id", logging.SanitizeLogValue(commandID))

	return nil
}

// TriggerDNASync sends a sync_dna command to a steward.
func (p *Publisher) TriggerDNASync(ctx context.Context, stewardID string) (string, error) {
	commandID, err := p.PublishCommand(ctx, stewardID, controlplaneTypes.CommandSyncDNA, nil)
	if err != nil {
		return "", fmt.Errorf("failed to trigger DNA sync: %w", err)
	}

	p.logger.Info("Triggered DNA sync",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"command_id", commandID)

	return commandID, nil
}
