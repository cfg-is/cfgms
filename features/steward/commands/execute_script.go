// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package commands

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/steward/operatorroster"
	scriptrelay "github.com/cfgis/cfgms/features/steward/script_relay"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

const (
	scriptPreviewMaxBytes  = 4096
	execOutputHardCapBytes = 1 << 20 // 1 MB combined stdout+stderr cap
	execOutputTruncMarker  = "\n[output truncated at 1 MB]"
)

// RegisterExecuteScriptHandler registers the built-in execute_script command handler on h.
// The handler extracts script params, invokes the script module executor, and publishes
// EventScriptCompleted (carrying exit code, duration, and bounded previews) or
// EventCommandFailed when the executor itself cannot run.
func (h *Handler) RegisterExecuteScriptHandler() {
	h.RegisterHandler(cpTypes.CommandExecuteScript, func(ctx context.Context, cmd *cpTypes.Command) error {
		return h.handleExecuteScript(ctx, cmd)
	})
}

// handleExecuteScript is the CommandFunc implementation for CommandExecuteScript.
// It always returns nil — the command outcome is communicated via onStatus events
// so that executeCommand does not emit a redundant EventCommandFailed.
func (h *Handler) handleExecuteScript(ctx context.Context, cmd *cpTypes.Command) error {
	// Extract params via type assertion per spec; zero-value on missing key is intentional.
	scriptContentB64, _ := cmd.Params["script_content"].(string)
	shellStr, _ := cmd.Params["shell"].(string)
	executionID, _ := cmd.Params["execution_id"].(string)
	executionContextStr, _ := cmd.Params["execution_context"].(string)
	scriptID, _ := cmd.Params["script_id"].(string)

	// Decode base64 script content — content is NEVER stored in a variable that gets logged.
	contentBytes, err := base64.StdEncoding.DecodeString(scriptContentB64)
	if err != nil {
		h.logger.Error("execute_script: invalid script_content encoding",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"execution_id", logging.SanitizeLogValue(executionID),
			"error", logging.SanitizeLogValue(err.Error()))
		h.sendScriptFailed(ctx, cmd, map[string]interface{}{
			"execution_id": executionID,
			"error":        "invalid script_content encoding: " + err.Error(),
		})
		return nil
	}

	// Extract required_api_scope — non-empty only for library scripts with
	// RequiredAPIScope set (Issue #1675). Inline run-command scripts never have a scope.
	requiredAPIScope := extractStringSlice(cmd.Params["required_api_scope"])

	// Timeout: timeout_seconds clamped to 60m, or the 5m inline default.
	timeout := commandTimeout(cmd)
	timeoutSecs := timeout.Seconds()

	// Map execution_context param to script.ExecutionContext.
	execCtx := script.ExecutionContextSystem
	if executionContextStr == string(script.ExecutionContextLoggedInUser) {
		execCtx = script.ExecutionContextLoggedInUser
	}

	cfg := &script.ScriptConfig{
		Content:          string(contentBytes), // content is placed only in ScriptConfig, never logged
		Shell:            script.ShellType(shellStr),
		Timeout:          timeout,
		ExecutionContext: execCtx,
		SigningPolicy:    script.SigningPolicyNone, // pre-flight verification is done in preflightScriptSignature
	}

	// Issue #1675: start per-execution relay when the script needs API access.
	// Guard: only LIBRARY scripts (non-empty script_id) ever get a relay socket.
	// Inline run-command dispatches NEVER create a socket regardless of
	// required_api_scope — the steward enforces this invariant here at the
	// handler layer rather than trusting the dispatcher to omit the param.
	isLibraryScript := scriptID != ""
	if err := h.bindScriptParameters(cmd, cfg, isLibraryScript, executionID); err != nil {
		h.logger.Error("execute_script: refusing invalid parameters",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"execution_id", logging.SanitizeLogValue(executionID))
		h.sendScriptFailed(ctx, cmd, map[string]interface{}{
			"execution_id": executionID,
			"error":        err.Error(),
		})
		return nil
	}
	h.warnInlineScope(cmd, executionID, isLibraryScript, requiredAPIScope)

	// The session user of a logged_in_user script is resolved once, here, and
	// handed to both the relay (what it shares) and the executor (whom it runs
	// the script as, cfg.RunAs), so the two can never name different accounts.
	if !h.resolveScriptRunAs(ctx, cmd, cfg, executionID) {
		return nil
	}

	var relay *scriptrelay.Relay
	if isLibraryScript && len(requiredAPIScope) > 0 {
		r, err := h.startScriptRelay(ctx, executionID, cfg)
		if err != nil {
			h.logger.Error("execute_script: failed to start relay",
				"command_id", logging.SanitizeLogValue(cmd.ID),
				"execution_id", logging.SanitizeLogValue(executionID),
				"error", logging.SanitizeLogValue(err.Error()))
			h.sendScriptFailed(ctx, cmd, map[string]interface{}{
				"execution_id": executionID,
				"error":        "relay start failed",
			})
			return nil
		}
		// Deferred, so a panic in the executor (recovered by the handler) still
		// stops the relay and removes its socket and helper directory.
		defer func() {
			r.Stop()
			h.unregisterRelay(executionID)
		}()
		relay = r
	}

	// Log only non-sensitive correlation data: SHA-256 prefix + byte length, never content.
	contentHash := sha256.Sum256(contentBytes)
	h.logger.Info("execute_script: starting",
		"command_id", logging.SanitizeLogValue(cmd.ID),
		"execution_id", logging.SanitizeLogValue(executionID),
		"shell", logging.SanitizeLogValue(shellStr),
		"content_sha256_prefix", fmt.Sprintf("%x", contentHash[:4]),
		"content_bytes", len(contentBytes),
		"timeout_seconds", int(timeoutSecs))

	// Derive a timeout context; ctx carries the connection-lifetime deadline so the
	// outer deadline still cancels first when it is shorter.
	timeoutCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	executor := script.NewExecutor(cfg)
	// The executor reports the script's root process once it has started: the
	// handler records that it started, and the relay, when there is one, serves
	// only this run's process tree from then on.
	var started atomic.Bool
	executor.SetOnStart(scriptOnStart(relay, &started))
	result, execErr := executor.Execute(timeoutCtx)

	if execErr != nil {
		h.logger.Error("execute_script: executor failed",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"execution_id", logging.SanitizeLogValue(executionID),
			"error", logging.SanitizeLogValue(execErr.Error()))
		h.sendScriptFailed(ctx, cmd, executorFailedDetails(executionID, execErr, int(timeoutSecs), started.Load()))
		return nil
	}

	// Apply 1 MB hard cap on combined stdout+stderr before generating previews.
	result.Stdout, result.Stderr = applyOutputCap(result.Stdout, result.Stderr, execOutputHardCapBytes)

	// Truncate previews to cap; excess bytes are silently dropped.
	// stdout_preview and stderr_preview are NEVER logged — only byte counts are.
	stdoutPreview := truncatePreview(result.Stdout, scriptPreviewMaxBytes)
	stderrPreview := truncatePreview(result.Stderr, scriptPreviewMaxBytes)

	h.logger.Info("execute_script: completed",
		"command_id", logging.SanitizeLogValue(cmd.ID),
		"execution_id", logging.SanitizeLogValue(executionID),
		"exit_code", result.ExitCode,
		"duration_ms", result.Duration.Milliseconds(),
		"stdout_bytes", len(result.Stdout),
		"stderr_bytes", len(result.Stderr))

	h.sendStatus(ctx, &cpTypes.Event{
		ID:        newEventID(),
		Type:      cpTypes.EventScriptCompleted,
		StewardID: h.stewardID,
		CommandID: cmd.ID,
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id":   executionID,
			"exit_code":      result.ExitCode,
			"duration_ms":    result.Duration.Milliseconds(),
			"stdout_preview": stdoutPreview,
			"stderr_preview": stderrPreview,
			"stdout":         result.Stdout, // full capped output (up to 1 MB); controller reads this key
			"stderr":         result.Stderr, // full capped output (up to 1 MB); controller reads this key
		},
	})

	// Emit script output via the S3 EventEmitter (additive to the ControlChannel path above).
	// stdout/stderr previews are secret-redacted then control-char-sanitized before emission.
	// Enqueue is non-blocking; the caller is never stalled on a slow or full emitter buffer.
	h.emitScriptOutput(cmd.ID, scriptID, executionID, result.ExitCode, result.Duration, stdoutPreview, stderrPreview)

	return nil
}

// resolveScriptRunAs sets cfg.RunAs to the session user when cfg runs in the
// logged_in_user context, and leaves cfg unchanged for the system context. It
// returns false when the user cannot be resolved, after logging it and sending
// the script-failed status for cmd.
func (h *Handler) resolveScriptRunAs(ctx context.Context, cmd *cpTypes.Command, cfg *script.ScriptConfig, executionID string) bool {
	execCtx := cfg.ExecutionContext
	if execCtx != script.ExecutionContextLoggedInUser {
		return true
	}
	runAs, err := script.ResolveExecutionUser(execCtx)
	if err != nil {
		h.logger.Error("execute_script: cannot resolve the logged-in user",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"execution_id", logging.SanitizeLogValue(executionID),
			"error", logging.SanitizeLogValue(err.Error()))
		h.sendScriptFailed(ctx, cmd, map[string]interface{}{
			"execution_id": executionID,
			"error":        "failed to apply execution context: " + err.Error(),
		})
		return false
	}
	cfg.RunAs = runAs
	return true
}

// scriptOnStart returns the executor's onStart callback: it records in started
// that the script's root process has started and, when relay is not nil, reports
// the process to the relay (scriptrelay.Relay.ScriptStarted).
func scriptOnStart(relay *scriptrelay.Relay, started *atomic.Bool) func(script.StartedProcess) {
	return func(p script.StartedProcess) {
		started.Store(true)
		if relay != nil {
			relay.ScriptStarted(p)
		}
	}
}

// executorFailedDetails are the command_failed details of a run whose executor
// returned execErr. When the script's process had started (for example a script
// killed at its timeout), they carry script_started "true", so the controller
// knows the script ran; event details travel as strings over gRPC. Otherwise the
// key is absent.
func executorFailedDetails(executionID string, execErr error, timeoutSecs int, started bool) map[string]interface{} {
	details := map[string]interface{}{
		"execution_id":    executionID,
		"error":           execErr.Error(),
		"timeout_seconds": timeoutSecs,
	}
	if started {
		details["script_started"] = "true"
	}
	return details
}

// sendScriptFailed reports an execute_script run that did not complete as
// EventCommandFailed with the given details.
func (h *Handler) sendScriptFailed(ctx context.Context, cmd *cpTypes.Command, details map[string]interface{}) {
	h.sendStatus(ctx, &cpTypes.Event{
		ID:        newEventID(),
		Type:      cpTypes.EventCommandFailed,
		StewardID: h.stewardID,
		CommandID: cmd.ID,
		Timestamp: time.Now(),
		Details:   details,
	})
}

// startScriptRelay opens the per-execution API relay, writes the helper for the
// script's shell (scriptrelay.Relay.InstallHelper), starts the relay, registers
// it for CommandRelayResponse dispatch and points cfg at it through the
// environment only: CFGMS_API_SOCKET, and the helper directory first on PATH
// (bash, sh, zsh) or PSModulePath (powershell, pwsh). cfg.Content is never
// changed, so the shell runs exactly the bytes the command carried. Stopping the
// relay removes the helper directory. On error nothing is left running,
// registered or on disk.
func (h *Handler) startScriptRelay(ctx context.Context, executionID string, cfg *script.ScriptConfig) (*scriptrelay.Relay, error) {
	// A logged_in_user script runs as the session user (cfg.RunAs, resolved
	// once by the caller), who must be able to reach the socket (Linux, macOS:
	// it owns the socket; Windows: a pipe ACE for its SID) and read the helper
	// directory.
	r, err := scriptrelay.NewRelay(executionID, h.stewardID, cfg.RunAs, h.sendStatus, h.logger)
	if err != nil {
		return nil, err
	}
	// The executor builds the script's environment from os.Environ() plus
	// cfg.Environment, so the helper's search-path entry is built on the same
	// inherited value and replaces it.
	env, err := r.InstallHelper(cfg.Shell, h.scriptHelperDir, os.Environ())
	if err != nil {
		r.Stop()
		return nil, err
	}
	r.Start(ctx)
	h.registerRelay(executionID, r)
	cfg.Environment = mergeEnv(cfg.Environment, env)
	return r, nil
}

// emitScriptOutput enqueues a script_output LogEntry on the S3 EventEmitter when one is
// configured. stdout and stderr are the already-bounded preview strings (scriptPreviewMaxBytes).
// Redaction is applied before sanitization: RedactString catches key=value patterns in free-form
// text; SanitizeLogValue strips control characters. RedactMap catches any field whose key matches
// the RedactedKeys deny-list. A nil emitter is a silent no-op.
func (h *Handler) emitScriptOutput(cmdID, scriptID, executionID string, exitCode int, duration time.Duration, stdout, stderr string) {
	if h.eventEmitter == nil {
		return
	}

	redactedStdout := logging.SanitizeLogValue(audit.RedactString(stdout))
	redactedStderr := logging.SanitizeLogValue(audit.RedactString(stderr))

	rawFields := map[string]interface{}{
		"event_kind":   "script_output",
		"cfg_id":       cmdID,
		"execution_id": executionID,
		"exit_code":    fmt.Sprintf("%d", exitCode),
		"duration_ms":  fmt.Sprintf("%d", duration.Milliseconds()),
		"stdout":       redactedStdout,
		"stderr":       redactedStderr,
	}
	if scriptID != "" {
		rawFields["script_id"] = scriptID
	}

	redactedFields := audit.RedactMap(rawFields)
	pbFields := make(map[string]string, len(redactedFields))
	for k, v := range redactedFields {
		if sv, ok := v.(string); ok {
			pbFields[k] = sv
		}
	}

	h.eventEmitter.Enqueue(&transportpb.LogEntry{
		StewardId: h.stewardID,
		Level:     transportpb.Severity_SEVERITY_INFO,
		Message:   "script_output",
		Timestamp: timestamppb.Now(),
		Fields:    pbFields,
	})
}

// applyOutputCap enforces a combined hard cap on stdout+stderr.
// stdout is filled first; remaining capacity goes to stderr.
// Appends execOutputTruncMarker to whichever buffer is truncated.
// Returns unchanged strings when len(stdout)+len(stderr) <= capBytes.
func applyOutputCap(stdout, stderr string, capBytes int) (string, string) {
	if len(stdout)+len(stderr) <= capBytes {
		return stdout, stderr
	}
	markerLen := len(execOutputTruncMarker)
	available := capBytes - markerLen
	if available < 0 {
		available = 0
	}
	if len(stdout) >= available {
		// stdout alone fills or exceeds the available budget; drop stderr.
		return stdout[:available] + execOutputTruncMarker, ""
	}
	// stdout fits; give stderr the remaining budget.
	remaining := available - len(stdout)
	return stdout, stderr[:remaining] + execOutputTruncMarker
}

// truncatePreview returns at most maxBytes bytes of s; excess is silently dropped.
func truncatePreview(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes]
}

// newEventID returns a monotonic event identifier.
func newEventID() string {
	return fmt.Sprintf("evt_%d", time.Now().UnixNano())
}

// reservedEnvelopeShells maps each envelope Shell value that is not a script shell
// to the purpose it is reserved for: a steward action (ActionShell), a terminal
// session (TerminalShell), a person's library-script run (LibraryRunShell, which
// binds a library script's identity, hash and inputs, never inline content) and the
// opening of a risky osquery table for a query set (TableOpeningShell).
var reservedEnvelopeShells = map[string]string{
	operatorpayload.ActionShell:     "steward actions",
	operatorpayload.TerminalShell:   "terminal sessions",
	operatorpayload.LibraryRunShell: "library-script runs",

	operatorpayload.TableOpeningShell: "query table openings",
}

// preflightScriptSignature verifies the script signature of a CommandExecuteScript
// command before goroutine dispatch. Returns ErrUnauthenticatedCommand on rejection.
//
// Library scripts (non-empty script_id): always verified against TrustedKeys; missing
// or invalid signatures are always rejected regardless of require_signed_adhoc. A
// library command that also carries a person's run proof has it verified as well
// (verifyLibraryScript, Epic #6900).
//
// Inline (ad-hoc) commands (Issue #3694): operator-signature verification is now
// mandatory and unconditional — the prior "skip verification when require_signed_adhoc
// is false" branch is gone. An inline command is the only execution path that reaches
// a steward with no library-script trust check at all, so making its enforcement
// configurable made it the weakest link; require_signed_adhoc no longer gates it. The
// signature must be over operatorpayload.CanonicalBytes of the reconstructed envelope
// (content, shell, targets, nonce, expiry) — a signature computed over content alone
// (the pre-#3694 format) does not verify against these bytes and is rejected. The
// envelope must also name this steward's own ID in Targets, must not be expired, and
// its nonce must not have been seen before (independent of the outer SignedCommand's
// own replay window — see envelopeNonceCache).
func (h *Handler) preflightScriptSignature(cmd *cpTypes.Command) error {
	scriptID, _ := cmd.Params["script_id"].(string)
	shellStr, _ := cmd.Params["shell"].(string)
	scriptContentB64, _ := cmd.Params["script_content"].(string)

	// An envelope signed for another purpose carries a Shell that is not a script
	// shell: refuse it here, before any verification or execution, so a captured
	// envelope re-sent as EXECUTE_SCRIPT is never run as a script.
	if purpose, reserved := reservedEnvelopeShells[shellStr]; reserved {
		return fmt.Errorf("%w: shell %q is reserved for %s", ErrUnauthenticatedCommand, shellStr, purpose)
	}

	isLibraryScript := scriptID != ""

	// Decode base64 content. Fail closed for library scripts and for inline commands
	// that carry a require_signed_adhoc-independent mandatory check; the legacy
	// fail-open branch is retained only for the case require_signed_adhoc reports
	// (a malformed inline payload that would fail identically when actually executed).
	contentBytes, err := base64.StdEncoding.DecodeString(scriptContentB64)
	if err != nil {
		if isLibraryScript || h.requireSignedAdhoc {
			return fmt.Errorf("%w: invalid script_content encoding", ErrUnauthenticatedCommand)
		}
		return nil
	}

	if isLibraryScript {
		return h.verifyLibraryScript(cmd, contentBytes, shellStr)
	}

	// Inline ad-hoc command: operator-envelope verification is mandatory, over either
	// credential type (Issue #3697 adds the WebAuthn branch alongside X.509). The
	// shared routine owns the credential check, target binding, expiry and nonce.
	return h.verifyOperatorEnvelope(cmd, contentBytes, shellStr)
}

// verifyLibraryScript verifies a library script on an unlocked steward. The
// publisher signature over the script bytes must verify against TrustedKeys. When
// the command also carries a person's run proof (any run_signature_* or webauthn_*
// param), that proof must verify too, for this exact run (verifyPersonRun) and
// within the action envelope ceiling, under the controller CA roots and
// revocation verifier an inline script is verified with; a proof that is present
// but fails for any reason refuses the command. Without a proof (a schedule, an
// event, a grant) the publisher signature alone decides, as before.
func (h *Handler) verifyLibraryScript(cmd *cpTypes.Command, contentBytes []byte, shellStr string) error {
	if err := h.verifyPublisherSignature(cmd, contentBytes, shellStr); err != nil {
		return err
	}
	if !hasPersonRunProof(cmd) {
		return nil
	}
	if envelopeExceedsMaxTTL(cmd, operatorpayload.ActionEnvelopeMaxTTL) {
		return fmt.Errorf("%w: person run envelope validity exceeds the maximum", ErrUnauthenticatedCommand)
	}
	return h.verifyPersonRun(cmd)
}

// verifyPublisherSignature verifies the publisher's (CI) signature of a library
// script against TrustedKeys. A missing or invalid signature is refused.
func (h *Handler) verifyPublisherSignature(cmd *cpTypes.Command, contentBytes []byte, shellStr string) error {
	sigAlgorithm := stringParam(cmd, "signature_algorithm")
	sigValue := stringParam(cmd, "signature_value")
	sigPublicKey := stringParam(cmd, "signature_public_key")
	// Library scripts always require a valid CI signature via TrustedKeys mode.
	// TrustModeAnyValid would accept any attacker key — explicitly use TrustedKeys.
	if sigAlgorithm == "" || sigValue == "" || sigPublicKey == "" {
		return fmt.Errorf("%w: library script requires a script signature", ErrUnauthenticatedCommand)
	}
	// Thumbprint is computed from the actual public key material — never from params,
	// which are attacker-controlled. Using sig.Thumbprint from params would let an
	// attacker set thumbprint to a trusted value while signing with an untrusted key.
	sig := &script.ScriptSignature{
		Algorithm:  sigAlgorithm,
		Signature:  sigValue,
		PublicKey:  sigPublicKey,
		Thumbprint: computeThumbprintFromPEM(sigPublicKey),
	}
	libraryCfg := script.ModuleSigningConfig{
		TrustMode:   script.TrustModeTrustedKeys,
		TrustedKeys: h.signingConfig.TrustedKeys,
	}
	if err := script.VerifyScriptSignature(contentBytes, sig, script.ShellType(shellStr), libraryCfg); err != nil {
		return fmt.Errorf("%w: library script verification failed: %v", ErrUnauthenticatedCommand, err)
	}
	return nil
}

// verifyX509OperatorSignature performs the mTLS/CSR-credential inline verification
// (Issue #3694/#3696): a raw signature over the canonical envelope bytes, then CA-chain
// and payload-signing-marker verification of the operator certificate.
func (h *Handler) verifyX509OperatorSignature(roots, intermediates *x509.CertPool, revocation *operatorroster.RevocationVerifier, envelope operatorpayload.Envelope, shellStr, sigAlgorithm, sigValue, sigPublicKey string) error {
	// Fail closed without usable CA roots: TrustModeAnyValid below accepts any key, so
	// the CA chain check is the only thing that authenticates the operator. Same
	// condition as open_terminal.
	if emptyPool(roots) {
		return fmt.Errorf("%w: operator verification requires a configured controller CA", ErrUnauthenticatedCommand)
	}

	canonicalBytes, err := operatorpayload.CanonicalBytes(envelope)
	if err != nil {
		return fmt.Errorf("%w: invalid operator envelope: %v", ErrUnauthenticatedCommand, err)
	}

	sig := &script.ScriptSignature{
		Algorithm: sigAlgorithm,
		Signature: sigValue,
		PublicKey: sigPublicKey,
	}
	// Cryptographic verification over the canonical envelope bytes — NOT raw content —
	// with any_valid mode; CA chain and marker check is separate below. Reusing
	// VerifyScriptSignature unmodified is deliberate (Issue #3694 Implementation
	// Notes): only the bytes fed to it change. A signature computed over content alone
	// (the pre-#3694 wire format) does not verify here, because contentBytes is only
	// one component of canonicalBytes.
	inlineCfg := script.ModuleSigningConfig{
		TrustMode: script.TrustModeAnyValid,
	}
	if err := script.VerifyScriptSignature(canonicalBytes, sig, script.ShellType(shellStr), inlineCfg); err != nil {
		return fmt.Errorf("%w: inline script verification failed: %v", ErrUnauthenticatedCommand, err)
	}

	// Operator credential verification: the signing credential must be trusted and
	// carry payload-signing authority. Routed through OperatorCredentialVerifier
	// (Issue #3694 Implementation Notes): x509OperatorCredentialVerifier and
	// webauthnOperatorCredentialVerifier (webauthn_credential_verifier.go, Issue #3697)
	// are its two implementations.
	x509Verifier, err := newX509OperatorCredentialVerifier(roots, intermediates, revocation, h.tenantID)
	if err != nil {
		return fmt.Errorf("%w: operator cert: %w", ErrUnauthenticatedCommand, err)
	}
	if err := OperatorCredentialVerifier(x509Verifier).Verify(envelope, []byte(sigPublicKey)); err != nil {
		return fmt.Errorf("%w: operator cert: %w", ErrUnauthenticatedCommand, err)
	}
	return nil
}

// verifyWebAuthnOperatorSignature verifies a WebAuthn-signed operator envelope (Issue
// #3697) via webauthnOperatorCredentialVerifier (webauthn_credential_verifier.go).
// Like verifyX509OperatorSignature, this fails closed when no CA roots are configured:
// a WebAuthn credential's public key has no source other than the CA-verified manifest
// carried in webauthnManifestJSON, so verification is refused rather than silently skipped
// (TestExecuteScriptHandler_WebAuthnSignedPayload_NoCARoots_Rejected asserts that
// branch directly, so a regression back to fail-open cannot ship unnoticed).
//
// The steward's own tenant path and its manifest freshness high-water mark are passed to
// the verifier: the roster is fleet-wide, so the entry's tenant must cover this steward,
// and a manifest older than one already accepted here must not resurrect a credential
// that has since been removed from the roster.
func (h *Handler) verifyWebAuthnOperatorSignature(roots, intermediates *x509.CertPool, envelope operatorpayload.Envelope, authDataB64, clientDataB64, sigB64, credIDB64, manifestJSON string) error {
	if emptyPool(roots) {
		return fmt.Errorf("%w: webauthn verification requires a configured controller CA", ErrUnauthenticatedCommand)
	}

	authData, err := base64.StdEncoding.DecodeString(authDataB64)
	if err != nil {
		return fmt.Errorf("%w: invalid webauthn authenticator_data encoding", ErrUnauthenticatedCommand)
	}
	clientDataJSON, err := base64.StdEncoding.DecodeString(clientDataB64)
	if err != nil {
		return fmt.Errorf("%w: invalid webauthn client_data_json encoding", ErrUnauthenticatedCommand)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("%w: invalid webauthn signature encoding", ErrUnauthenticatedCommand)
	}
	credID, err := base64.StdEncoding.DecodeString(credIDB64)
	if err != nil {
		return fmt.Errorf("%w: invalid webauthn credential_id encoding", ErrUnauthenticatedCommand)
	}

	proof, err := json.Marshal(webauthnAssertionProof{
		AuthenticatorData:  authData,
		ClientDataJSON:     clientDataJSON,
		Signature:          sigBytes,
		CredentialID:       credID,
		SignedManifestJSON: manifestJSON,
	})
	if err != nil {
		return fmt.Errorf("%w: failed to build webauthn proof: %v", ErrUnauthenticatedCommand, err)
	}

	credVerifier := OperatorCredentialVerifier(&webauthnOperatorCredentialVerifier{
		caRoots:       roots,
		intermediates: intermediates,
		stewardTenant: h.tenantID,
		grant:         operatorPayloadSignGrant,
		freshness:     h.webauthnManifestFloor,
	})
	if err := credVerifier.Verify(envelope, proof); err != nil {
		return fmt.Errorf("%w: webauthn credential: %v", ErrUnauthenticatedCommand, err)
	}
	return nil
}

// computeThumbprintFromPEM returns hex(sha256(DER)) of the first PEM block in pemStr.
// Works for both X.509 certificates and PKIX public keys — block.Bytes is the raw DER
// in both cases. Returns empty string when pemStr contains no valid PEM block.
func computeThumbprintFromPEM(pemStr string) string {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return ""
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}

// extractStringSlice converts an interface{} value (as stored in cmd.Params after
// JSON deserialisation) to []string. Accepts []interface{} (from JSON) or []string.
func extractStringSlice(v interface{}) []string {
	if v == nil {
		return nil
	}
	if s, ok := v.([]interface{}); ok {
		result := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok && str != "" {
				result = append(result, str)
			}
		}
		return result
	}
	if s, ok := v.([]string); ok {
		return s
	}
	return nil
}

// mergeEnv merges additional key-value pairs into base, returning a new map.
// base may be nil.
func mergeEnv(base, additional map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(additional))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range additional {
		out[k] = v
	}
	return out
}

// OperatorCredentialVerifier verifies that an operator credential (proof) authorizes
// envelope. It is the seam Issue #3694's Implementation Notes call for: two
// implementations exist — x509OperatorCredentialVerifier wraps the X.509 certificate
// check, whose marker requirement Issue #3696 switched from the admin-bundle marker to
// the CSR-issued payload-signing marker, and webauthnOperatorCredentialVerifier
// (webauthn_credential_verifier.go, Issue #3697) verifies a WebAuthn assertion for the
// browser-only-operator path — preflightScriptSignature calls through this interface
// rather than a single hardcoded verification path so neither change requires
// touching it again.
type OperatorCredentialVerifier interface {
	// Verify reports whether proof authorizes envelope under this credential type.
	Verify(envelope operatorpayload.Envelope, proof []byte) error
}

// x509OperatorCredentialVerifier is the current OperatorCredentialVerifier
// implementation: proof is the PEM-encoded operator certificate (signature_public_key),
// verified against caRoots with the payload-signing marker check (verifyOperatorCert,
// HasPayloadSigningMarker per Issue #3696 — the admin-bundle marker no longer qualifies
// a certificate to sign an operator payload). It does not use envelope: the
// cryptographic binding of the envelope to the signature is verified separately, by
// script.VerifyScriptSignature, before this is ever called.
type x509OperatorCredentialVerifier struct {
	caRoots *x509.CertPool

	// intermediates are extra certificates the operator certificate may chain
	// through to caRoots (a locked steward takes them from the signer chain).
	intermediates *x509.CertPool

	// revocationVerifier answers whether the certificate's serial has been revoked
	// (Issue #3699) and whether the steward's revocation state is fresh enough to
	// say so. Never nil: newX509OperatorCredentialVerifier refuses to build without it.
	revocationVerifier *operatorroster.RevocationVerifier

	// stewardTenant is this steward's own tenant path, used to confine a fleet-wide X.509
	// signer roster entry to the tenant subtree its owning account belongs to — see
	// webauthnOperatorCredentialVerifier.stewardTenant, which applies the same rule. Empty
	// means the steward does not know its tenant; only a root-scope entry is accepted then.
	stewardTenant string
}

// errNoRevocationVerifier is the construction error for an X.509 operator verifier built
// without a revocation verifier. A missing verifier is never a silent skip: without it
// the steward could not know whether the signing certificate had been revoked.
var errNoRevocationVerifier = errors.New("x509 operator verification requires a revocation verifier")

// newX509OperatorCredentialVerifier builds the X.509 OperatorCredentialVerifier. A nil
// revocation verifier is a construction error.
func newX509OperatorCredentialVerifier(caRoots, intermediates *x509.CertPool, revocation *operatorroster.RevocationVerifier, stewardTenant string) (*x509OperatorCredentialVerifier, error) {
	if revocation == nil {
		return nil, errNoRevocationVerifier
	}
	return &x509OperatorCredentialVerifier{
		caRoots:            caRoots,
		intermediates:      intermediates,
		revocationVerifier: revocation,
		stewardTenant:      stewardTenant,
	}, nil
}

// Verify implements OperatorCredentialVerifier: the certificate must pass verifyOperatorCert
// and its signer must be authorized by the verified signer roster (authorizeX509Signer).
func (v *x509OperatorCredentialVerifier) Verify(_ operatorpayload.Envelope, proof []byte) error {
	now := time.Now()
	parsedCert, err := verifyOperatorCert(string(proof), v.caRoots, v.intermediates, v.revocationVerifier, now)
	if err != nil {
		return err
	}
	return authorizeX509Signer(parsedCert, v.revocationVerifier, v.stewardTenant, now)
}

// verifyOperatorCert parses publicKeyPEM as an X.509 certificate and verifies that it
// chains to caRoots with client-auth EKU, has not expired, carries the CFGMS
// payload-signing marker (Issue #3696), and has not been revoked (Issue #3699). The
// revocation check fails closed: with no verified revocation manifest, or one older than
// operatorroster.ManifestMaxAge, the certificate is refused with an error wrapping
// operatorroster.ErrRevocationStateUnknown. An
// admin-bundle certificate — carrying AdminMarkerOID but not PayloadSigningMarkerOID —
// chains and has the right EKU but is rejected here: it authenticates mTLS transport,
// not operator payload signing. intermediates, when non-nil, are certificates the
// operator certificate may chain through to caRoots. It returns the parsed certificate so the
// caller can authorize its signer (authorizeX509Signer): chain, marker and revocation say the
// key is one the controller issued and has not withdrawn, not that its owner may sign here.
func verifyOperatorCert(publicKeyPEM string, caRoots, intermediates *x509.CertPool, revocationVerifier *operatorroster.RevocationVerifier, now time.Time) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in signature_public_key")
	}
	parsedCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	opts := x509.VerifyOptions{
		Roots:         caRoots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if _, err := parsedCert.Verify(opts); err != nil {
		return nil, fmt.Errorf("certificate chain verification: %w", err)
	}
	if !cert.HasPayloadSigningMarker(parsedCert) {
		return nil, fmt.Errorf("operator certificate is not a payload-signing certificate")
	}
	if revocationVerifier == nil {
		return nil, errNoRevocationVerifier
	}
	if err := revocationVerifier.CheckRevocation(parsedCert.SerialNumber.String(), now); err != nil {
		return nil, err
	}
	return parsedCert, nil
}

// authorizeX509Signer decides whether the owner of a chain-verified operator certificate may
// sign an operator payload on this steward — the X.509 counterpart of the roster checks in
// webauthnOperatorCredentialVerifier.resolveCredential, applied to the same kind of signed
// manifest under the same freshness bound (webauthnManifestMaxAge). It requires, in order:
//
//   - the certificate names an owning account in its account-binding extension. A payload-signing
//     certificate without one (issued before the extension existed, or by any path that does
//     not bind) is refused outright; there is no unbound fallback;
//   - a signer roster this steward verified itself and that is no older than the freshness
//     bound. The roster is the only source of the signer's authority, so its absence is a
//     refusal, never a pass;
//   - a roster entry for this certificate's serial that names the same account, grants
//     operator-payload:sign, and whose tenant (or root scope, or covered tenants) covers this
//     steward's tenant. Every matching entry is examined and the first that authorizes wins.
//
// The steward does not claim to verify the principal that dispatched the command: binding the
// signature to the dispatching principal is the controller's check. What this establishes is
// that the key's owner is an account the controller currently authorizes to sign for this
// steward's tenant.
func authorizeX509Signer(parsedCert *x509.Certificate, revocation *operatorroster.RevocationVerifier, stewardTenant string, now time.Time) error {
	accountID, bound := cert.AccountBindingFromCertificate(parsedCert)
	if !bound {
		return fmt.Errorf("operator certificate is not bound to an account")
	}
	if revocation == nil {
		return fmt.Errorf("no operator signer roster is available")
	}
	roster, ok := revocation.X509SignerRoster()
	if !ok {
		return fmt.Errorf("no verified operator signer roster is available")
	}
	if age := now.Sub(roster.IssuedAt()); age > webauthnManifestMaxAge {
		return fmt.Errorf("operator signer roster is older than the %s freshness window", webauthnManifestMaxAge)
	}
	entries := roster.SignersForSerial(parsedCert.SerialNumber.String())
	if len(entries) == 0 {
		return fmt.Errorf("operator certificate is not in the authorized signer roster")
	}
	var matchErr error
	for i := range entries {
		entry := &entries[i]
		if entry.AccountID != accountID {
			matchErr = fmt.Errorf("roster entry names a different owning account")
			continue
		}
		if !slices.Contains(entry.Grants, operatorPayloadSignGrant) {
			matchErr = fmt.Errorf("signer is not granted %s", operatorPayloadSignGrant)
			continue
		}
		if !rosterEntryCoversTenant(entry.RootScope, entry.TenantID, entry.CoveredTenantIDs, stewardTenant) {
			matchErr = fmt.Errorf("signer is scoped to a tenant that does not cover this steward")
			continue
		}
		return nil
	}
	return matchErr
}

// warnInlineScope logs the anomaly of an inline command carrying
// required_api_scope: the scope is dropped and the command runs without a relay.
func (h *Handler) warnInlineScope(cmd *cpTypes.Command, executionID string, isLibrary bool, scope []string) {
	if isLibrary || len(scope) == 0 {
		return
	}
	h.logger.Warn("execute_script: ignoring required_api_scope on inline command — relay sockets are library-script only",
		"command_id", logging.SanitizeLogValue(cmd.ID),
		"execution_id", logging.SanitizeLogValue(executionID))
}
