// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package commands provides command handling for steward operations.
//
// This package implements the command handler that processes commands
// from the controller and executes appropriate actions (Story #198).
//
// Story #665: Command dispatch state is now persisted to a CommandStore so that
// executing/completed/failed status survives a process restart. The in-memory
// executing map retains only the context.CancelFunc needed for in-flight
// cancellation; all durable state is in the store.
//
// Story #919: Commands are authenticated before dispatch. Every SignedCommand
// is verified for signature, replay, StewardID, and Params size.
package commands

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/steward/operatorroster"
	scriptrelay "github.com/cfgis/cfgms/features/steward/script_relay"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Handler processes control plane commands from the controller.
type Handler struct {
	mu sync.RWMutex

	// Steward identification
	stewardID string

	// remoteTerminalDisabled is steward-local policy (Issue #5146).
	remoteTerminalDisabled atomic.Bool

	// remover runs steward.remove; nil means unsupported. Protected by mu.
	remover Remover
	// removalHost is what the steward tells a removal. Protected by mu.
	removalHost RemovalHost
	// removalMu lets one removal at a time run.
	removalMu sync.Mutex

	// commandTimeoutOverride replaces defaultCommandTimeout; tests set it.
	commandTimeoutOverride time.Duration

	// Command handlers
	handlers map[cpTypes.CommandType]CommandFunc

	// Status callback for reporting back to controller via events
	onStatus StatusCallback

	// Logger
	logger logging.Logger

	// onPanic is called with a component name after a recovered panic (see Config.OnPanic).
	onPanic func(component string)

	// CommandStore for durable command dispatch state (Story #665).
	// When nil the handler operates without persistence (in-memory only).
	store business.CommandStore

	// Execution tracking — holds only the CancelFunc for in-flight cancellation.
	// Durable state (status, timestamps, result) lives in the CommandStore.
	executing map[string]*executionContext

	// wg tracks in-flight executeCommand goroutines to support graceful shutdown
	// and deterministic test synchronization.
	wg sync.WaitGroup

	// Story #919: command authentication fields.

	// verifier validates the cryptographic signature on each SignedCommand.
	// When nil, signature verification is skipped (unsecured/transitional mode).
	verifier signature.Verifier

	// verifierGen counts the replacements of verifier. signingPushes counts the
	// admitted push_signing_cert commands whose handler has not returned, and
	// signingPushesEnded is closed when that count returns to zero (nil at zero).
	// All three are protected by mu.
	verifierGen        uint64
	signingPushes      int
	signingPushesEnded chan struct{}

	// replayWindow is the maximum age of a command timestamp before it is
	// rejected as a potential replay.
	replayWindow time.Duration

	// executingRestartTimeout bounds how long a command may sit in "executing"
	// before a startup sweep treats it as abandoned (Issue #3757, ADR-031
	// Decision 2). Only executing records started at least this long ago are
	// failed with "controller_restart"; pending records are never touched by
	// the sweep at all — they were never mid-attempt, so a restart cannot have
	// interrupted anything for them to fail.
	executingRestartTimeout time.Duration

	// replayCache detects duplicate command IDs within the replay window.
	replayCache *ttlReplayCache

	// envelopeNonceCache detects a reused operator-payload envelope nonce
	// (Issue #3694), independently of replayCache: replayCache dedups the outer
	// SignedCommand.ID, which a compromised controller (or a stale relay) could
	// rewrap with a fresh ID and timestamp around a captured, still-validly-signed
	// inner envelope. envelopeNonceCache catches that case because it keys on the
	// operator's own signed nonce, not on anything the outer command controls.
	envelopeNonceCache *ttlReplayCache

	// maxParamsBytes is the maximum allowed JSON-serialized size of Command.Params.
	maxParamsBytes int

	// Story #1671: script signature verification fields.

	// signingConfig holds the steward-level script signing policy used for pre-dispatch
	// verification of CommandExecuteScript commands.
	signingConfig script.ModuleSigningConfig

	// requireSignedAdhoc mirrors ScriptSigningConfig.RequireSignedAdhoc: when true,
	// inline ad-hoc commands must carry a valid script signature before dispatch.
	requireSignedAdhoc bool

	// controllerCARoots is the certificate pool for verifying operator-signed inline
	// command certificates. When nil, CA chain verification of operator certs is skipped.
	controllerCARoots *x509.CertPool

	// tenantID is this steward's own tenant path, used to confine an authorized
	// WebAuthn credential to the tenant subtree it was registered in (Issue #3697).
	tenantID string

	// webauthnManifestFloor is the per-steward high-water mark of accepted
	// authorized-credential-manifest issuance instants (Issue #3697). Shared across
	// verifications so a captured older manifest — one still listing a since-removed
	// credential — cannot be replayed after a newer one has been honoured.
	webauthnManifestFloor *manifestFreshnessFloor

	// revocationVerifier answers whether an operator certificate's serial has been
	// revoked, from the last signed revocation manifest this steward independently
	// verified for itself (Issue #3699). New refuses a handler with controller CA
	// roots (the only configuration that verifies X.509 operator signatures) and no
	// verifier, so it is non-nil wherever X.509 operator payloads can be accepted.
	revocationVerifier *operatorroster.RevocationVerifier

	// Issue #1675: per-execution relay registry.
	// relays maps executionID → *scriptrelay.Relay for CommandRelayResponse dispatch.
	relays sync.Map

	// scriptHelperDir is the base the per-execution relay helper directories are
	// created in on Linux and macOS; empty means the platform default. See
	// Config.ScriptHelperDir.
	scriptHelperDir string

	// eventEmitter streams script output events to the controller via LogStream (Issue #2143).
	// When nil, script output emission is skipped (e.g. tests without a live gRPC connection).
	eventEmitter EventEmitter

	// locked, when non-nil, makes this a locked-trust handler: it verifies only
	// through a baked root and is entered only via HandleLockedCommand.
	locked *LockedTrust

	// lockedCmds binds, per command pointer, the trust HandleLockedCommand
	// selected for it, until the command finishes.
	lockedCmds sync.Map
}

// CommandFunc is a function that handles a specific command type.
type CommandFunc func(ctx context.Context, cmd *cpTypes.Command) error

// StatusCallback is called when status events should be published to controller.
type StatusCallback func(ctx context.Context, event *cpTypes.Event)

// executionContext tracks in-flight cancellation only.
// All durable command state is written to the CommandStore.
type executionContext struct {
	Cancel context.CancelFunc
}

// Config holds command handler configuration.
type Config struct {
	// StewardID identifies this steward
	StewardID string

	// OnStatus callback for status updates
	OnStatus StatusCallback

	// Logger for command execution logging
	Logger logging.Logger

	// OnPanic, when non-nil, is called with the component name ("command_handler") after the handler recovered from a panic in command
	// execution or signature verification. It must record a fixed-string reason;
	// the recovered value is never passed on.
	OnPanic func(component string)

	// Store is the durable command dispatch state backend (Story #665).
	// When nil, state transitions are not persisted across restarts.
	Store business.CommandStore

	// Verifier validates command signatures (Story #919).
	// When nil, signature verification is skipped.
	Verifier signature.Verifier

	// ReplayWindow is the maximum age of an accepted command timestamp.
	// Defaults to 5 minutes when zero.
	ReplayWindow time.Duration

	// ExecutingRestartTimeout bounds how long a command may sit in "executing"
	// before the startup sweep treats it as abandoned and fails it with
	// "controller_restart" (Issue #3757). Defaults to 5 minutes when zero.
	// Pending records are never touched by the sweep regardless of this value.
	ExecutingRestartTimeout time.Duration

	// MaxParamsBytes is the maximum JSON-serialized size of Command.Params.
	// Defaults to 65536 (64 KiB) when zero.
	MaxParamsBytes int

	// Story #1671: script signature verification.

	// SigningConfig is the script module signing policy for CommandExecuteScript
	// pre-dispatch verification. Library scripts always require TrustedKeys verification;
	// inline scripts require a valid signature when RequireSignedAdhoc is true.
	SigningConfig script.ModuleSigningConfig

	// RequireSignedAdhoc, when true, requires all inline ad-hoc CommandExecuteScript
	// commands to carry a valid script signature before dispatch.
	RequireSignedAdhoc bool

	// ControllerCARoots is the certificate pool for verifying operator-signed inline
	// command certs. When nil, CA chain verification of operator certs is skipped.
	ControllerCARoots *x509.CertPool

	// TenantID is this steward's own tenant path. It confines a fleet-wide
	// authorized-WebAuthn-credential roster entry (Issue #3697) to the tenant subtree
	// its owning account belongs to. Empty in standalone mode or before registration
	// has assigned one, in which case only a root-scope entry authorizes execution.
	TenantID string

	// EventEmitter, when non-nil, receives script output LogEntry events after each
	// CommandExecuteScript completes (Issue #2143). Enqueue must never block.
	EventEmitter EventEmitter

	// ScriptHelperDir is the steward-owned directory the per-execution script API
	// relay helper directories are created in on Linux and macOS. Empty means the
	// platform default (/var/lib/cfgms-script-helpers on Linux,
	// /Library/Application Support/cfgms-script-helpers on macOS). It is
	// created if missing (never its parent), kept at mode 0711 and refused
	// when it is a symlink or
	// not owned by the steward user. Not used on Windows, where the helper
	// directory is always created in the admin-only script staging base. Tests
	// set it to a temporary directory.
	ScriptHelperDir string

	// RevocationVerifier answers whether an operator certificate has been revoked,
	// from the last signed revocation manifest independently verified against this
	// steward's controller CA (Issue #3699). Required whenever ControllerCARoots is
	// set: New fails otherwise. An X.509 operator payload is accepted only while the
	// verifier holds a manifest no older than operatorroster.ManifestMaxAge.
	RevocationVerifier *operatorroster.RevocationVerifier

	// Locked builds a locked-trust handler (report-only link). It is a separate
	// construction, not a flag on the normal verifier: Verifier, Store,
	// ControllerCARoots and RevocationVerifier must be unset, inline commands
	// always need a signature (RequireSignedAdhoc is forced true), and the
	// handler has no durable state. Config can only restrict: nothing in Config
	// widens what a locked handler accepts.
	Locked *LockedTrust
}

const (
	defaultReplayWindow  = 5 * time.Minute
	defaultMaxParamBytes = 64 * 1024

	// defaultExecutingRestartTimeout bounds how long a command may sit in
	// "executing" before the startup sweep treats it as abandoned (Issue #3757).
	// 5 minutes covers the vast majority of steward command executions (see the
	// 30s default per-command timeout in executeCommand) with headroom for
	// slower ones; a still-executing record that young is more likely mid-attempt
	// across a fast crash/restart than truly stuck, so the sweep leaves it alone
	// and lets it either complete or reach its own execution timeout.
	defaultExecutingRestartTimeout = 5 * time.Minute

	// envelopeNonceCacheTTL bounds how long an operator-payload envelope nonce is
	// remembered for replay detection (Issue #3694). It is independent of — and
	// deliberately longer-lived than — replayWindow: an envelope's own ExpiresAt
	// is the authorization bound, but a nonce must stay in the dedup cache at
	// least that long to catch a replay near the end of a long-lived envelope's
	// validity window.
	envelopeNonceCacheTTL = 24 * time.Hour
)

// New creates a new command handler and, when a CommandStore is configured,
// sweeps commands left in "executing" state from a previous run that have been
// executing longer than ExecutingRestartTimeout, marking them as failed with
// reason "controller_restart" (Issue #3757). Commands in "pending" state are
// never touched by this sweep — a restart never fails a queued delivery
// (ADR-031 Decision 2).
func New(cfg *Config) (*Handler, error) {
	if err := cfg.validateRequired(); err != nil {
		return nil, err
	}

	replayWindow := cfg.ReplayWindow
	if replayWindow == 0 {
		replayWindow = defaultReplayWindow
	}
	executingRestartTimeout := cfg.ExecutingRestartTimeout
	if executingRestartTimeout == 0 {
		executingRestartTimeout = defaultExecutingRestartTimeout
	}
	maxParamsBytes := cfg.MaxParamsBytes
	if maxParamsBytes == 0 {
		maxParamsBytes = defaultMaxParamBytes
	}

	local := *cfg // applyLocked narrows the copy, never the caller's Config
	cfg = &local
	if err := cfg.applyLocked(); err != nil {
		return nil, err
	}

	if err := cfg.requireRevocationVerifier(); err != nil {
		return nil, err
	}

	h := &Handler{
		locked:                  cfg.Locked,
		stewardID:               cfg.StewardID,
		handlers:                make(map[cpTypes.CommandType]CommandFunc),
		onStatus:                cfg.OnStatus,
		logger:                  cfg.Logger,
		onPanic:                 cfg.OnPanic,
		store:                   cfg.Store,
		executing:               make(map[string]*executionContext),
		verifier:                cfg.Verifier,
		replayWindow:            replayWindow,
		executingRestartTimeout: executingRestartTimeout,
		replayCache:             newReplayCache(replayWindow),
		envelopeNonceCache:      newReplayCache(envelopeNonceCacheTTL),
		maxParamsBytes:          maxParamsBytes,
		signingConfig:           cfg.SigningConfig,
		requireSignedAdhoc:      cfg.RequireSignedAdhoc,
		controllerCARoots:       cfg.ControllerCARoots,
		tenantID:                cfg.TenantID,
		webauthnManifestFloor:   &manifestFreshnessFloor{},
		revocationVerifier:      cfg.RevocationVerifier,
		eventEmitter:            cfg.EventEmitter,
		scriptHelperDir:         cfg.ScriptHelperDir,
	}

	// Startup sweep: flip stale "executing" records from a previous run to "failed".
	if cfg.Store != nil {
		if err := h.sweepStaleExecutingCommands(context.Background()); err != nil {
			// Log but do not abort startup — stale records do not block operation.
			cfg.Logger.Error("Failed to sweep stale executing commands on startup",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}

	return h, nil
}

// validateRequired rejects a Config missing a field every handler needs.
func (cfg *Config) validateRequired() error {
	if cfg.StewardID == "" {
		return fmt.Errorf("steward ID is required")
	}
	if cfg.OnStatus == nil {
		return fmt.Errorf("status callback is required")
	}
	if cfg.Logger == nil {
		return fmt.Errorf("logger is required")
	}
	return nil
}

// requireRevocationVerifier fails construction when the handler can verify X.509
// operator signatures (controller CA roots configured) but has no revocation
// verifier; the absence is a construction error, never a silent skip of the
// revocation check.
func (cfg *Config) requireRevocationVerifier() error {
	if cfg.ControllerCARoots != nil && cfg.RevocationVerifier == nil {
		return fmt.Errorf("controller CA roots require a revocation verifier: %w", errNoRevocationVerifier)
	}
	return nil
}

// Wait blocks until all in-flight executeCommand goroutines have finished.
// Useful for graceful shutdown and deterministic test synchronization.
func (h *Handler) Wait() {
	h.wg.Wait()
}

// UpdateVerifier replaces the handler's signature verifier. Called after a
// push_signing_cert command updates the steward's trust set so that subsequent
// commands signed with the newly trusted cert are accepted without reconnecting
// (Issue #1844).
func (h *Handler) UpdateVerifier(v signature.Verifier) {
	h.mu.Lock()
	h.verifier = v
	h.verifierGen++
	h.mu.Unlock()
}

// beginSigningPush counts cmd as a signing certificate push in progress until the
// returned function is called, which also ends its place in the stream order. That
// function may be called more than once. For any other command type both do nothing.
func (h *Handler) beginSigningPush(cmd *cpTypes.Command, position *cpTypes.StreamPosition) (end func()) {
	if cmd.Type != cpTypes.CommandPushSigningCert {
		return func() {}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.signingPushes == 0 {
		h.signingPushesEnded = make(chan struct{})
	}
	h.signingPushes++
	return sync.OnceFunc(func() {
		h.uncountSigningPush()
		position.EndPush()
	})
}

func (h *Handler) uncountSigningPush() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.signingPushes--
	if h.signingPushes == 0 {
		close(h.signingPushesEnded)
		h.signingPushesEnded = nil
	}
}

// HasVerifier reports whether the handler verifies command signatures. A handler
// without a verifier skips that check, so its commands are not authenticated.
func (h *Handler) HasVerifier() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.verifier != nil
}

// RevocationVerifier returns the operator-certificate revocation verifier wired into
// this handler (Issue #3699/#4400), so a caller can observe whether a manifest has
// been verified without this package duplicating operatorroster's own storage. Used
// by the steward's transport-layer manifest-fetch wiring (features/steward/client) and
// by tests exercising that wiring end to end. May be nil if the handler was built
// without one.
func (h *Handler) RevocationVerifier() *operatorroster.RevocationVerifier {
	return h.revocationVerifier
}

// sweepStaleExecutingCommands marks commands left in "executing" state (from a
// crashed or restarted process) as "failed" with error "controller_restart" —
// but only once they have been executing longer than executingRestartTimeout
// (Issue #3757, ADR-031 Decision 2). "executing" implies a delivery attempt was
// genuinely in flight when the process stopped; a record that started executing
// more recently than the timeout may simply have survived a fast restart mid-step
// and is left alone to either complete or age past the timeout on a later sweep.
// "pending" records are never listed or touched here at all — pending means no
// attempt was ever made, so a restart cannot have interrupted anything to fail;
// they stay pending and are drained via ListPendingDeliveries.
func (h *Handler) sweepStaleExecutingCommands(ctx context.Context) error {
	executing, err := h.store.ListCommandsByStatus(ctx, business.CommandStatusExecuting)
	if err != nil {
		return fmt.Errorf("listing executing commands: %w", err)
	}

	now := time.Now()
	for _, cmd := range executing {
		if cmd.StartedAt != nil && now.Sub(*cmd.StartedAt) < h.executingRestartTimeout {
			// Started recently enough that this may be a fast restart mid-attempt
			// rather than a genuinely abandoned command; a later sweep re-evaluates it.
			continue
		}
		if err := h.store.UpdateCommandStatus(ctx, cmd.ID,
			business.CommandStatusFailed, nil, "controller_restart"); err != nil {
			h.logger.Error("Failed to mark stale command as failed",
				"command_id", logging.SanitizeLogValue(cmd.ID),
				"error", logging.SanitizeLogValue(err.Error()))
		} else {
			h.logger.Info("Marked stale executing command as failed (controller_restart)",
				"command_id", logging.SanitizeLogValue(cmd.ID))
		}
	}
	return nil
}

// RegisterHandler registers a handler function for a specific command type.
func (h *Handler) RegisterHandler(cmdType cpTypes.CommandType, handler CommandFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.handlers[cmdType] = handler
	h.logger.Info("Registered command handler", "type", cmdType)
}

// RegisterRelayResponseHandler registers a command handler for CommandRelayResponse
// that dispatches incoming relay responses to the per-execution Relay named by
// execution_id; the Relay matches the answer to its waiting request. Call once
// after creating a normal Handler (Issue #1675); a locked handler refuses
// relay_response before dispatch and does not register it.
func (h *Handler) RegisterRelayResponseHandler() {
	h.RegisterHandler(cpTypes.CommandRelayResponse, func(_ context.Context, cmd *cpTypes.Command) error {
		execID, _ := cmd.Params["execution_id"].(string)
		if execID == "" {
			return nil
		}
		if v, ok := h.relays.Load(execID); ok {
			v.(*scriptrelay.Relay).DeliverRelayResponse(cmd)
		}
		return nil
	})
}

// registerRelay adds a relay to the handler's per-execution registry.
func (h *Handler) registerRelay(executionID string, r *scriptrelay.Relay) {
	h.relays.Store(executionID, r)
}

// unregisterRelay removes the relay for executionID from the handler's registry.
func (h *Handler) unregisterRelay(executionID string) {
	h.relays.Delete(executionID)
}

// verifySafely calls verifier.Verify and converts a panic inside it into a
// verification failure. Fail closed: a verifier that panics rejects the command,
// so nothing is executed. The recover wraps only the verification call.
func (h *Handler) verifySafely(verifier signature.Verifier, data []byte, sig *signature.ConfigSignature) (err error) {
	defer func() {
		if r := recover(); r != nil {
			h.logger.Error("Command signature verification panicked; command rejected",
				"panic", logging.SanitizeLogValue(fmt.Sprint(r)))
			if h.onPanic != nil {
				h.onPanic(panicComponentVerifier)
			}
			err = errVerifierPanicked
		}
	}()
	return verifier.Verify(data, sig)
}

// HandleCommand processes an incoming signed command from the controller.
//
// Story #919: Before dispatching, the command is authenticated:
//  0. A command whose wire type this build does not map is refused as
//     ErrUnsupportedCommandType (version skew), after the stamped-v1 refusal and
//     before any signing bytes are computed; it is not a signature failure.
//  1. Signature is verified against the signing payload version the command names
//     (CommandSigningBytesVersion) when a verifier is configured. A stamped v1 command
//     (Term > 0) is always refused before verification (Issue #5285). The operator-proof
//     params are then set to their wire strings (restoreOperatorProofParams).
//  2. signed.Command.StewardID must match this handler's steward identity.
//  3. signed.Command.Timestamp must be within the configured replay window.
//  4. signed.Command.ID must not already be present in the replay cache (dedup).
//  5. json.Marshal(signed.Command.Params) must not exceed maxParamsBytes.
func (h *Handler) HandleCommand(ctx context.Context, signed *cpTypes.SignedCommand) error {
	if signed == nil {
		return ErrUnauthenticatedCommand
	}
	// A locked-trust handler checks the link per command and has no verifier to
	// fall back on: it is entered only through HandleLockedCommand.
	if h.locked != nil {
		return refuse("", "a locked handler accepts commands only through the locked path")
	}

	cmd := &signed.Command

	// A stamped command (Term > 0) signed over the v1 payload carries a term its
	// signature does not cover, so it is refused from first start, before any
	// signature verification and with no state consulted (Issue #5285).
	if cpTypes.CommandPayloadVersion(cmd) == cpTypes.SigningPayloadV1 && cmd.Term > 0 {
		return fmt.Errorf("%w: stamped command signed without term coverage", ErrUnauthenticatedCommand)
	}

	// A wire type this build does not map decodes to an empty Command.Type, so the
	// signed bytes cannot be rebuilt and the command cannot be verified. Refuse it as
	// unsupported — not as a signature failure — and execute nothing: no replay-cache
	// entry, no command record, no dispatch. Fail-closed: it never skips verification.
	if signed.UnmappedWireType != nil {
		h.logger.Warn("Refused a command of a type this steward does not support",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"wire_type", int64(*signed.UnmappedWireType))
		return ErrUnsupportedCommandType
	}

	// 1. Signature verification (only when a verifier is configured).
	if err := h.verifyCommandSignature(signed); err != nil {
		return err
	}
	restoreOperatorProofParams(signed)
	restorePersonRunScriptID(signed)
	restoreRemovalExecutionID(signed)

	if err := h.admitCommand(cmd); err != nil {
		return err
	}

	// 6. Script signature pre-flight (Story #1671): verify before goroutine dispatch
	// so ErrUnauthenticatedCommand is returned synchronously and the executor is never
	// invoked on rejection.
	if cmd.Type == cpTypes.CommandExecuteScript {
		if err := h.preflightScriptSignature(cmd); err != nil {
			return err
		}
	}

	return h.dispatch(ctx, cmd, signed.Position)
}

// admitCommand applies steps 2 to 5 of HandleCommand, in that order: steward ID,
// timestamp freshness, replay deduplication and the params size bound.
func (h *Handler) admitCommand(cmd *cpTypes.Command) error {
	if err := h.checkAddressAndAge(cmd); err != nil {
		return err
	}
	if !h.replayCache.Add(cmd.ID) {
		return ErrCommandDuplicate
	}
	return h.checkParamsSize(cmd)
}

// checkAddressAndAge refuses a command for another steward and one outside the replay
// window.
func (h *Handler) checkAddressAndAge(cmd *cpTypes.Command) error {
	if cmd.StewardID != h.stewardID {
		return ErrWrongSteward
	}
	if time.Since(cmd.Timestamp) > h.replayWindow {
		return ErrCommandStale
	}
	return nil
}

// verifyCommandSignature authenticates signed against the configured verifier. It is
// a no-op when no verifier is configured.
func (h *Handler) verifyCommandSignature(signed *cpTypes.SignedCommand) error {
	cmd := &signed.Command
	// Read verifier under the lock because UpdateVerifier may replace it concurrently
	// after a push_signing_cert delivery (Issue #1844).
	h.mu.RLock()
	verifier, verifierGen := h.verifier, h.verifierGen
	h.mu.RUnlock()
	if verifier == nil {
		return nil
	}
	if signed.Signature == nil {
		return ErrUnauthenticatedCommand
	}
	// Use the proto-wire string map (RawParams) when available so the canonical
	// bytes match what the controller signed. Fall back to InterfaceParamsToStringMap
	// for commands created without a proto round-trip (e.g. tests).
	rawParams := signed.RawParams
	if rawParams == nil {
		rawParams = cpTypes.InterfaceParamsToStringMap(cmd.Params)
	}
	// Verify against the payload version the command names. An absent version
	// is v1 and never selects v2 (Issue #5174).
	version := cpTypes.CommandPayloadVersion(cmd)
	cmdBytes, err := cpTypes.CommandSigningBytesVersion(cmd, rawParams, version)
	if err != nil {
		// An unknown signing-payload version is version skew, not tampering: keep
		// the sentinel in the chain and do not report it as unauthenticated.
		return fmt.Errorf("refused command signing payload: %w", err)
	}
	if err := h.verifySafely(verifier, cmdBytes, signed.Signature); err != nil {
		return &SignatureCheckError{cause: err, handler: h, verifierGen: verifierGen}
	}
	return nil
}

// checkParamsSize refuses a command whose JSON-serialized params exceed the bound.
func (h *Handler) checkParamsSize(cmd *cpTypes.Command) error {
	if len(cmd.Params) == 0 {
		return nil
	}
	paramBytes, err := json.Marshal(cmd.Params)
	if err != nil {
		return fmt.Errorf("%w: invalid params", ErrParamsTooLarge)
	}
	if len(paramBytes) > h.maxParamsBytes {
		return ErrParamsTooLarge
	}
	return nil
}

// dispatch records an authenticated command and runs it in the background. position is
// the command's place in the stream order, nil when it has none.
func (h *Handler) dispatch(ctx context.Context, cmd *cpTypes.Command, position *cpTypes.StreamPosition) error {
	// Counted before the store write and the event below: a command that the pushed
	// certificate signs can arrive while they run.
	endSigningPush := h.beginSigningPush(cmd, position)
	started := false
	defer func() {
		// The provider recovers a panic of the store or the status callback; the
		// count must not outlive it.
		if !started {
			endSigningPush()
		}
	}()

	h.logger.Debug("Received command", "id", logging.SanitizeLogValue(cmd.ID), "type", logging.SanitizeLogValue(string(cmd.Type)))

	// Persist incoming command record (Story #665).
	if h.store != nil {
		record := &business.CommandRecord{
			ID:        cmd.ID,
			Type:      string(cmd.Type),
			StewardID: h.stewardID, // raw value — SanitizeLogValue is for log output only
			IssuedAt:  cmd.Timestamp,
		}
		if err := h.store.CreateCommandRecord(ctx, record); err != nil {
			h.logger.Error("Failed to persist incoming command record",
				"command_id", logging.SanitizeLogValue(cmd.ID),
				"error", logging.SanitizeLogValue(err.Error()))
			// Do not abort — command execution continues without durable record.
		}
	}

	// Register the in-flight execution before the received event is published:
	// a caller that reacts to the event by calling Wait must observe it, and
	// WaitGroup.Add must not race a Wait that starts at a zero counter.
	h.wg.Add(1)

	// Send command received event
	h.sendStatus(ctx, &cpTypes.Event{
		ID:        fmt.Sprintf("evt_%d", time.Now().UnixNano()),
		Type:      cpTypes.EventCommandReceived,
		StewardID: h.stewardID,
		CommandID: cmd.ID,
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"command_type": string(cmd.Type),
		},
	})

	// Execute command in background; wg.Done is called inside executeCommand.
	// #nosec G118 -- accepted commands intentionally outlive receipt handling;
	// executeCommand applies a command timeout and Handler.Stop waits on h.wg.
	go h.executeCommand(cmd, endSigningPush)
	started = true

	return nil
}

const (
	// defaultCommandTimeout bounds command types that carry no timeout of their own.
	defaultCommandTimeout = 30 * time.Second
	// defaultInlineScriptTimeout is the execution timeout of a CommandExecuteScript
	// that arrives without timeout_seconds.
	defaultInlineScriptTimeout = script.DefaultScriptTimeout
	// maxScriptTimeout caps the timeout a controller may request for a script.
	maxScriptTimeout = script.MaxScriptTimeout
	// scriptReportGrace is how long the command context outlives the script deadline.
	scriptReportGrace = 30 * time.Second
)

// commandTimeout returns the execution timeout for cmd. For CommandExecuteScript it
// is timeout_seconds clamped to maxScriptTimeout, or defaultInlineScriptTimeout when
// absent; other command types use timeout_seconds or defaultCommandTimeout.
func commandTimeout(cmd *cpTypes.Command) time.Duration {
	secs, ok := cmd.Params["timeout_seconds"].(float64)
	hasTimeout := ok && secs > 0
	if cmd.Type == cpTypes.CommandExecuteScript {
		if !hasTimeout {
			return defaultInlineScriptTimeout
		}
		if secs >= maxScriptTimeout.Seconds() {
			return maxScriptTimeout
		}
		return time.Duration(secs * float64(time.Second))
	}
	if !hasTimeout {
		return defaultCommandTimeout
	}
	return time.Duration(secs * float64(time.Second))
}

// commandContext is the context cmd runs in.
func (h *Handler) commandContext(cmd *cpTypes.Command) (context.Context, context.CancelFunc) {
	if isRemoval(cmd) {
		return h.removalContext()
	}
	timeout := commandTimeout(cmd)
	switch {
	case cmd.Type == cpTypes.CommandExecuteScript:
		// The script executor enforces its own deadline (commandTimeout) and reports
		// the timeout; the outer context outlives it so that report can still be sent.
		timeout += scriptReportGrace
	case h.commandTimeoutOverride > 0:
		timeout = h.commandTimeoutOverride
	}
	return context.WithTimeout(context.Background(), timeout)
}

// recordCommandStatus writes a command's status to the store when one is configured.
// A store error is logged under failureMsg and does not stop the command's lifecycle.
func (h *Handler) recordCommandStatus(ctx context.Context, commandID string, status business.CommandStatus,
	result map[string]interface{}, errorMessage, failureMsg string) {
	if h.store == nil {
		return
	}
	if err := h.store.UpdateCommandStatus(ctx, commandID, status, result, errorMessage); err != nil {
		h.logger.Error(failureMsg,
			"command_id", logging.SanitizeLogValue(commandID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// executeCommand executes a command with timeout and error handling. It calls
// endSigningPush when the command's handler has returned, before the result is
// reported, so a slow control channel does not prolong a push.
func (h *Handler) executeCommand(cmd *cpTypes.Command, endSigningPush func()) {
	defer h.wg.Done()
	// Registered after wg.Done so it runs first: a panic in a command handler is
	// recovered here, the command is marked failed, and the process keeps running.
	// runtime.Goexit is not intercepted (recover returns nil for it).
	defer h.recoverExecution(cmd)
	// Registered last so it runs first: a panic ends the push before it is reported.
	defer endSigningPush()

	h.logger.Info("Executing command",
		"command_id", logging.SanitizeLogValue(cmd.ID),
		"type", logging.SanitizeLogValue(string(cmd.Type)),
		"timestamp", cmd.Timestamp)

	ctx, cancel := h.commandContext(cmd)
	defer cancel()

	// Track in-flight cancellation (CancelFunc only — not persisted).
	h.mu.Lock()
	h.executing[cmd.ID] = &executionContext{Cancel: cancel}
	h.mu.Unlock()

	// Transition to executing state in the store.
	h.recordCommandStatus(ctx, cmd.ID, business.CommandStatusExecuting, nil, "",
		"Failed to update command status to executing")

	// Clean up in-flight tracking on exit.
	defer func() {
		h.mu.Lock()
		delete(h.executing, cmd.ID)
		h.mu.Unlock()
	}()

	// Get handler for this command type
	h.mu.RLock()
	handler, exists := h.handlers[cmd.Type]
	h.mu.RUnlock()

	if !exists {
		h.logger.Error("No handler registered for command type",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"type", logging.SanitizeLogValue(string(cmd.Type)))

		h.recordCommandStatus(ctx, cmd.ID, business.CommandStatusFailed, nil,
			fmt.Sprintf("no handler for command type: %s", cmd.Type),
			"Failed to update command status to failed (no handler)")

		h.sendStatus(ctx, &cpTypes.Event{
			ID:        fmt.Sprintf("evt_%d", time.Now().UnixNano()),
			Type:      cpTypes.EventCommandFailed,
			StewardID: h.stewardID,
			CommandID: cmd.ID,
			Timestamp: time.Now(),
			Details: map[string]interface{}{
				"error": fmt.Sprintf("no handler for command type: %s", cmd.Type),
			},
		})
		return
	}

	// Execute handler
	startTime := time.Now()
	err := handler(ctx, cmd)
	endSigningPush()
	executionTime := time.Since(startTime)

	if err != nil {
		h.logger.Error("Command execution failed",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"type", logging.SanitizeLogValue(string(cmd.Type)),
			"error", logging.SanitizeLogValue(err.Error()),
			"execution_time", executionTime)

		h.recordCommandStatus(ctx, cmd.ID, business.CommandStatusFailed, nil, err.Error(),
			"Failed to update command status to failed")

		h.sendStatus(ctx, &cpTypes.Event{
			ID:        fmt.Sprintf("evt_%d", time.Now().UnixNano()),
			Type:      cpTypes.EventCommandFailed,
			StewardID: h.stewardID,
			CommandID: cmd.ID,
			Timestamp: time.Now(),
			Details: map[string]interface{}{
				"error":             err.Error(),
				"execution_time_ms": executionTime.Milliseconds(),
			},
		})
		return
	}

	h.logger.Info("Command completed successfully",
		"command_id", logging.SanitizeLogValue(cmd.ID),
		"type", logging.SanitizeLogValue(string(cmd.Type)),
		"execution_time", executionTime)

	h.recordCommandStatus(ctx, cmd.ID, business.CommandStatusCompleted,
		map[string]interface{}{"execution_time_ms": executionTime.Milliseconds()}, "",
		"Failed to update command status to completed")

	h.sendStatus(ctx, &cpTypes.Event{
		ID:        fmt.Sprintf("evt_%d", time.Now().UnixNano()),
		Type:      cpTypes.EventCommandCompleted,
		StewardID: h.stewardID,
		CommandID: cmd.ID,
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_time_ms": executionTime.Milliseconds(),
		},
	})
}

// sendStatus publishes a status event via the callback.
func (h *Handler) sendStatus(ctx context.Context, event *cpTypes.Event) {
	if h.onStatus != nil {
		h.onStatus(ctx, event)
	}
}

// Component names passed to Config.OnPanic.
//
// Both use the provider's "command_handler" name so one reason covers the whole
// command path and clears when the next command completes without a panic.
const (
	panicComponentExecutor = "command_handler"
	panicComponentVerifier = "command_handler"
)

// errVerifierPanicked is the fixed verification failure for a verifier panic;
// the recovered value is never part of it.
var errVerifierPanicked = fmt.Errorf("signature verification failed unexpectedly")

// recoverExecution is deferred by executeCommand. It recovers a panic raised by
// a command handler, logs it (sanitized), reports the command as failed with a
// fixed string, and lets the process keep running.
func (h *Handler) recoverExecution(cmd *cpTypes.Command) {
	// Runs on every exit: drop the trust a locked command was bound to.
	h.lockedCmds.Delete(cmd)
	r := recover()
	if r == nil {
		return
	}
	h.logger.Error("Command execution panicked; recovered",
		"command_id", logging.SanitizeLogValue(cmd.ID),
		"type", logging.SanitizeLogValue(string(cmd.Type)),
		"panic", logging.SanitizeLogValue(fmt.Sprint(r)))
	if h.onPanic != nil {
		h.onPanic(panicComponentExecutor)
	}

	const failure = "command handler panicked"
	ctx, cancel := context.WithTimeout(context.Background(), defaultCommandTimeout)
	defer cancel()
	if h.store != nil {
		if err := h.store.UpdateCommandStatus(ctx, cmd.ID, business.CommandStatusFailed, nil, failure); err != nil {
			h.logger.Error("Failed to update command status to failed (panic)",
				"command_id", logging.SanitizeLogValue(cmd.ID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	h.sendStatus(ctx, &cpTypes.Event{
		ID:        fmt.Sprintf("evt_%d", time.Now().UnixNano()),
		Type:      cpTypes.EventCommandFailed,
		StewardID: h.stewardID,
		CommandID: cmd.ID,
		Timestamp: time.Now(),
		Details:   map[string]interface{}{"error": failure},
	})
}
