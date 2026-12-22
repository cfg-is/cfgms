// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package operatorpayload

import "fmt"

// LibraryRunShell is the Envelope.Shell value for a person's signature over one run
// of a library script. The shell is part of the signed bytes and this value is not a
// script shell, ActionShell, TerminalShell or WorkflowShell, so a library-run
// signature can never authorize an inline script, a steward action, a terminal or a
// workflow version, and none of those signatures can authorize a library run. It
// must never join the script shell allow-list. The interpreter the script runs
// under is bound inside the content (LibraryRun.Shell), not here.
const LibraryRunShell = "library-script-run"

// libraryRunContentVersion is the versioned prefix field ("v") of the library-run
// content.
const libraryRunContentVersion = 1

// LibraryRun is what a person signs to run a library script once: the script's
// identity, the SHA-256 of the exact script bytes the steward will run, the
// interpreter, and the parameter values the script is given. Binding all of them
// stops the controller altering the script, its interpreter or its inputs in transit.
type LibraryRun struct {
	// ScriptID is the library script identifier (the command's script_id).
	ScriptID string
	// ScriptSHA256 is the lower-case hex SHA-256 of the exact script bytes.
	ScriptSHA256 string
	// Shell is the interpreter the script runs under (the command's shell).
	Shell string
	// Parameters are the parameter values delivered to the script, by name.
	Parameters map[string]string
}

// libraryRunContent fixes the key order of the canonical JSON. Parameter keys are
// sorted by encoding/json when it marshals a map.
type libraryRunContent struct {
	V            int               `json:"v"`
	ScriptID     string            `json:"script_id"`
	ScriptSHA256 string            `json:"script_sha256"`
	Shell        string            `json:"shell"`
	Parameters   map[string]string `json:"parameters"`
}

// LibraryRunContent returns the deterministic canonical JSON a person signs as
// Envelope.Content for r, with Envelope.Shell set to LibraryRunShell: a leading
// "v":1 field, a fixed key order, sorted parameter keys and no insignificant
// whitespace. A nil and an empty parameter set encode the same.
//
// It rejects an empty script ID or shell, a script hash that is not 64 lower-case
// hex characters, an empty parameter key, and any field that is not valid UTF-8 or
// holds a control character.
func LibraryRunContent(r LibraryRun) ([]byte, error) {
	for _, f := range []struct{ name, value string }{
		{"script id", r.ScriptID},
		{"shell", r.Shell},
	} {
		if f.value == "" {
			return nil, fmt.Errorf("%w: library run %s is empty", ErrInvalidEnvelope, f.name)
		}
		if err := rejectControlChars("library run "+f.name, f.value); err != nil {
			return nil, err
		}
	}
	if !isLowerHexSHA256(r.ScriptSHA256) {
		return nil, fmt.Errorf("%w: library run script hash is not a lower-case hex SHA-256", ErrInvalidEnvelope)
	}
	params, err := canonicalParameters("library run", r.Parameters)
	if err != nil {
		return nil, err
	}
	return encodeCanonicalJSON("library run", libraryRunContent{
		V:            libraryRunContentVersion,
		ScriptID:     r.ScriptID,
		ScriptSHA256: r.ScriptSHA256,
		Shell:        r.Shell,
		Parameters:   params,
	})
}
