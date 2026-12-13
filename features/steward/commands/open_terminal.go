// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package commands

import (
	"context"
	"errors"
	"fmt"

	"github.com/cfgis/cfgms/features/terminal/shell"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// TerminalDialer opens a bidirectional Terminal RPC stream to the controller
// and bridges it to a local PTY for the duration of the session.
// Implemented by client.TerminalBridge.
type TerminalDialer interface {
	Dial(ctx context.Context, sessionID, shellStr string, cols, rows int) error
}

// ErrRemoteTerminalDisabled is returned for every open_terminal command when the
// endpoint's local steward.cfg disables remote terminal.
var ErrRemoteTerminalDisabled = errors.New("remote terminal disabled by local policy")

// DisableRemoteTerminal makes the open_terminal handler refuse every command.
// It is called once at start-up from the local steward.cfg; there is no runtime
// toggle, so only a restart can change it.
func (h *Handler) DisableRemoteTerminal() {
	h.remoteTerminalDisabled.Store(true)
}

// RegisterOpenTerminalHandler registers the open_terminal command handler on h.
// dialer opens the Terminal RPC stream and bridges it to a PTY; it is created
// by the client package and injected here so the commands package does not import
// the transport client directly.
func (h *Handler) RegisterOpenTerminalHandler(dialer TerminalDialer) {
	h.RegisterHandler(cpTypes.CommandOpenTerminal, func(ctx context.Context, cmd *cpTypes.Command) error {
		return h.handleOpenTerminal(ctx, cmd, dialer)
	})
}

// handleOpenTerminal validates params and starts the terminal bridge in a background
// goroutine. It returns an error synchronously when the shell param is not in the
// platform allowlist, ensuring shell.Factory is never invoked on an untrusted string.
// On success the command completes immediately and the bridge runs independently.
func (h *Handler) handleOpenTerminal(ctx context.Context, cmd *cpTypes.Command, dialer TerminalDialer) error {
	sessionID, _ := cmd.Params["session_id"].(string)
	// Local policy comes first: before any envelope check, shell lookup or dialer call.
	if h.remoteTerminalDisabled.Load() {
		h.logger.Info("open_terminal: refused, remote terminal disabled by local policy",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"session_id", logging.SanitizeLogValue(sessionID))
		return ErrRemoteTerminalDisabled
	}
	shellStr, _ := cmd.Params["shell"].(string)

	cols, rows := terminalSize(cmd)

	// Authenticate first, before the allowlist, any logging of session details or the
	// dialer. An omitted shell fails closed: the controller always sends an explicit
	// shell and the operator signs that exact string.
	if shellStr == "" {
		return fmt.Errorf("%w: open_terminal requires an explicit shell", ErrUnauthenticatedCommand)
	}
	// Fail closed without controller CA roots: the envelope signature alone proves
	// nothing about who signed it, so a terminal is never opened on it.
	termRoots, _, _, trustErr := h.operatorTrust(cmd)
	if trustErr != nil {
		return trustErr
	}
	if emptyPool(termRoots) {
		return fmt.Errorf("%w: open_terminal requires a configured controller CA to verify the operator credential", ErrUnauthenticatedCommand)
	}
	content, err := operatorpayload.TerminalContent(h.stewardID, shellStr)
	if err != nil {
		return fmt.Errorf("%w: malformed open_terminal: %v", ErrUnauthenticatedCommand, err)
	}
	// The shared verifier checks expiry but not a ceiling. Checked first so a refused
	// envelope does not consume its nonce.
	if envelopeExceedsMaxTTL(cmd, operatorpayload.TerminalEnvelopeMaxTTL) {
		return fmt.Errorf("%w: terminal envelope validity exceeds the maximum", ErrUnauthenticatedCommand)
	}
	if err := h.verifyOperatorEnvelope(cmd, content, operatorpayload.TerminalShell); err != nil {
		h.logger.Warn("open_terminal: operator envelope rejected",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		return err
	}

	// Validate against the platform allowlist BEFORE touching shell.Factory.
	// An arbitrary string from Command.params must never reach CreateExecutor.
	if !isAllowedShell(shellStr) {
		h.logger.Warn("open_terminal: rejected non-allowlisted shell param",
			"command_id", logging.SanitizeLogValue(cmd.ID),
			"session_id", logging.SanitizeLogValue(sessionID))
		return fmt.Errorf("open_terminal: unsupported shell %q", shellStr)
	}

	h.logger.Info("open_terminal: starting bridge",
		"command_id", logging.SanitizeLogValue(cmd.ID),
		"session_id", logging.SanitizeLogValue(sessionID),
		"shell", logging.SanitizeLogValue(shellStr),
		"cols", cols,
		"rows", rows)

	// Run the bridge in a background goroutine; the command itself returns
	// immediately (EventCommandCompleted) while the PTY session runs as long as
	// the stream stays open. The bridge is responsible for its own teardown.
	// #nosec G118 -- the authenticated terminal stream intentionally outlives
	// command receipt and dialer.Dial owns teardown when the stream closes.
	go func() {
		if err := dialer.Dial(context.Background(), sessionID, shellStr, cols, rows); err != nil {
			h.logger.Error("open_terminal: bridge exited with error",
				"session_id", logging.SanitizeLogValue(sessionID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		h.logger.Info("open_terminal: bridge closed", "session_id", logging.SanitizeLogValue(sessionID))
	}()

	return nil
}

// terminalSize reads the requested terminal size, defaulting to 80x24.
func terminalSize(cmd *cpTypes.Command) (cols, rows int) {
	cols, rows = 80, 24
	if c, ok := cmd.Params["cols"].(float64); ok && c > 0 {
		cols = int(c)
	}
	if r, ok := cmd.Params["rows"].(float64); ok && r > 0 {
		rows = int(r)
	}
	return cols, rows
}

// isAllowedShell returns true when s is in the platform-specific shell allowlist
// enforced by features/terminal/shell.GetSupportedShells.
func isAllowedShell(s string) bool {
	for _, allowed := range shell.GetSupportedShells() {
		if s == allowed {
			return true
		}
	}
	return false
}
