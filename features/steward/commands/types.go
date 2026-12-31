// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package commands

import (
	"errors"
	"fmt"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
)

// EventEmitter receives script output LogEntry events via the S3 out-of-band
// channel. Enqueue must never block the caller — implementations drop and count
// when the internal buffer is full (ADR-012 §2).
type EventEmitter interface {
	Enqueue(entry *transportpb.LogEntry)
}

// Sentinel errors returned by HandleCommand for each authentication rejection path.
var (
	// ErrUnauthenticatedCommand is returned when a command has no signature or the
	// signature verification fails.
	ErrUnauthenticatedCommand = errors.New("unauthenticated command")

	// ErrUnsupportedCommandType is returned when the command's wire type is one this
	// build has no mapping for, typically because the controller is newer than the
	// steward (version skew). It is not an authentication failure and does not wrap
	// ErrUnauthenticatedCommand: the signed type string is unknown, so the command
	// cannot be verified, and it is refused without being executed. The receive path
	// reports it as invalid_command.
	ErrUnsupportedCommandType = errors.New("unsupported command type")

	// ErrCommandReplay is returned when a command timestamp exceeds the replay window
	// or when the command ID has already been processed within the current window.
	ErrCommandReplay = errors.New("command replay detected")

	// ErrCommandStale is returned when the command timestamp is outside the replay
	// window. It wraps ErrCommandReplay, so errors.Is(err, ErrCommandReplay) holds.
	ErrCommandStale = fmt.Errorf("%w: timestamp outside replay window", ErrCommandReplay)

	// ErrCommandDuplicate is returned when the command ID is already in the replay
	// cache. It wraps ErrCommandReplay, so errors.Is(err, ErrCommandReplay) holds.
	ErrCommandDuplicate = fmt.Errorf("%w: command ID already processed", ErrCommandReplay)

	// ErrWrongSteward is returned when the command's StewardID does not match this
	// handler's steward identity.
	ErrWrongSteward = errors.New("command addressed to wrong steward")

	// ErrParamsTooLarge is returned when the JSON-serialized Params exceed the
	// configured maxParamsBytes limit.
	ErrParamsTooLarge = errors.New("command params too large")
)

// SignatureCheckError is returned when a command's signature verifies against no
// certificate the handler trusts. It matches ErrUnauthenticatedCommand. No other
// refusal has this type: a missing signature, a stamped v1 command and the script
// and operator signature checks can never succeed against a newer certificate set.
type SignatureCheckError struct {
	cause       error
	handler     *Handler
	verifierGen uint64 // the generation of the verifier the check used
}

func (e *SignatureCheckError) Error() string {
	return fmt.Sprintf("%v: %v", ErrUnauthenticatedCommand, e.cause)
}

// Unwrap returns ErrUnauthenticatedCommand and the verifier's own error.
func (e *SignatureCheckError) Unwrap() []error {
	return []error{ErrUnauthenticatedCommand, e.cause}
}

// SigningPush reports whether a second check can have another result: verifierChanged
// is true when the handler's verifier was replaced after the failed check read it, and
// inProgress is closed when the signing certificate pushes now being applied have
// ended. inProgress is nil when there are none.
func (e *SignatureCheckError) SigningPush() (inProgress <-chan struct{}, verifierChanged bool) {
	e.handler.mu.RLock()
	defer e.handler.mu.RUnlock()
	return e.handler.signingPushesEnded, e.handler.verifierGen != e.verifierGen
}
