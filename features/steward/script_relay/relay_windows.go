// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package scriptrelay

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"

	winio "github.com/Microsoft/go-winio"
)

// pipeNamePrefix is the Windows named-pipe namespace the relay pipe lives in.
const pipeNamePrefix = `\\.\pipe\`

// relayPipeName returns `\\.\pipe\cfgms-<label>-<16 hex>` for the execution. The
// random suffix makes the name unpredictable, so another local process cannot
// create the pipe first and wait for the script to connect to it.
func relayPipeName(executionID string) (string, error) {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("random pipe suffix: %w", err)
	}
	return pipeNamePrefix + "cfgms-" + execIDLabel(executionID) + "-" + hex.EncodeToString(suffix[:]), nil
}

// initSocket creates a Windows named pipe for the execution with a DACL that
// grants access only to the owner (OW). The default named-pipe DACL is too
// broad; the explicit descriptor prevents other local users from connecting.
func initSocket(r *Relay) error {
	pipeName, err := relayPipeName(r.executionID)
	if err != nil {
		return err
	}

	// DACL: protected, allow generic-all to object owner only.
	ln, err := winio.ListenPipe(pipeName, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;OW)",
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	})
	if err != nil {
		return fmt.Errorf("listen named pipe: %w", err)
	}

	r.socketPath = pipeName
	r.ln = ln
	return nil
}

// cleanupSocket closes the named pipe listener (already closed by Stop).
// Windows named pipes are automatically removed when the last handle is closed.
func cleanupSocket(_ *Relay) {}
