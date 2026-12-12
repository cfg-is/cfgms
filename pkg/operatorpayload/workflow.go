// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package operatorpayload

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// WorkflowShell is the Envelope.Shell value for an operator-signed published workflow
// version. The shell is part of the signed bytes and is deliberately NOT a member of the
// script shell allow-list: a signature made to publish a workflow version can never
// authorize a script, a steward action or a terminal, nor the reverse. It must never
// join the script shell allow-list.
const WorkflowShell = "workflow-version"

// WorkflowEnvelopeMaxTTL bounds the publish ceremony only: the window between the
// controller issuing the WebAuthn challenge (begin) and the operator's assertion being
// accepted (finish). It equals ActionEnvelopeMaxTTL.
//
// It does NOT bound the stored signature. A published version's signature is kept
// long-term, and its validity is the hash binding to the exact version, so verifying a
// stored signature must not apply this TTL or compare ExpiresAt against the current time.
const WorkflowEnvelopeMaxTTL = ActionEnvelopeMaxTTL

// workflowContentVersion is the versioned prefix field ("v") of the workflow content.
const workflowContentVersion = 1

// workflowContentHashHexLen is the length of a hex-encoded SHA-256 digest.
const workflowContentHashHexLen = 64

// WorkflowVersion identifies the exact workflow version a tenant publishes. ContentHash
// is the lowercase hex SHA-256 of the canonical YAML of the workflow definition; this
// package takes it as input and does not compute it. ScriptBindings are the library
// script versions the version's script steps reference, each with the approval hash of
// the version it resolved to when the publisher tapped; they are signed with the rest.
type WorkflowVersion struct {
	TenantID       string
	Name           string
	Version        string
	ContentHash    string
	ScriptBindings []WorkflowScriptBinding
}

// WorkflowScriptBinding binds one library script reference of a published workflow
// version to the approval hash of the library version it resolved to. ApprovalHash is
// a lowercase hex SHA-256; this package takes it as input and does not compute it.
type WorkflowScriptBinding struct {
	ScriptID      string `yaml:"script_id" json:"script_id"`
	ScriptVersion string `yaml:"script_version" json:"script_version"`
	ApprovalHash  string `yaml:"approval_hash" json:"approval_hash"`
}

// workflowContent fixes the key order of the canonical JSON. script_bindings is omitted
// when there are none, so a version without script steps signs the same bytes it
// always did.
type workflowContent struct {
	V              int                     `json:"v"`
	TenantID       string                  `json:"tenant_id"`
	Name           string                  `json:"name"`
	Version        string                  `json:"version"`
	ContentHash    string                  `json:"content_hash"`
	ScriptBindings []WorkflowScriptBinding `json:"script_bindings,omitempty"`
}

// validate rejects empty fields, control characters, invalid UTF-8, a malformed content
// hash and tenant IDs that cannot be an envelope target.
func (w WorkflowVersion) validate() error {
	if err := requireWorkflowFields([][2]string{
		{"tenant ID", w.TenantID},
		{"name", w.Name},
		{"version", w.Version},
		{"content hash", w.ContentHash},
	}); err != nil {
		return err
	}
	if err := requireCleanField("workflow tenant ID", w.TenantID); err != nil {
		return err
	}
	if strings.Contains(w.TenantID, envelopeTargetSep) {
		return fmt.Errorf("%w: workflow tenant ID contains the reserved %q separator",
			ErrInvalidEnvelope, envelopeTargetSep)
	}
	if !isLowerHexSHA256(w.ContentHash) {
		return fmt.Errorf("%w: workflow content hash is not a lowercase hex SHA-256", ErrInvalidEnvelope)
	}
	return validateScriptBindings(w.ScriptBindings)
}

// requireWorkflowFields rejects an empty field or one with a control character or
// invalid UTF-8. Each field is a {name, value} pair.
func requireWorkflowFields(fields [][2]string) error {
	for _, f := range fields {
		if f[1] == "" {
			return fmt.Errorf("%w: workflow %s is empty", ErrInvalidEnvelope, f[0])
		}
		if err := rejectControlChars("workflow "+f[0], f[1]); err != nil {
			return err
		}
	}
	return nil
}

// isLowerHexSHA256 reports whether s is a lowercase hex-encoded SHA-256 digest.
func isLowerHexSHA256(s string) bool {
	if len(s) != workflowContentHashHexLen || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// validateScriptBindings rejects a binding with an empty or control-character field or
// a malformed approval hash, and two bindings for the same script id and version.
func validateScriptBindings(bindings []WorkflowScriptBinding) error {
	seen := make(map[[2]string]bool, len(bindings))
	for _, b := range bindings {
		if err := requireWorkflowFields([][2]string{
			{"script binding id", b.ScriptID},
			{"script binding version", b.ScriptVersion},
		}); err != nil {
			return err
		}
		if !isLowerHexSHA256(b.ApprovalHash) {
			return fmt.Errorf("%w: workflow script binding hash is not a lowercase hex SHA-256", ErrInvalidEnvelope)
		}
		key := [2]string{b.ScriptID, b.ScriptVersion}
		if seen[key] {
			return fmt.Errorf("%w: workflow script binding is duplicated", ErrInvalidEnvelope)
		}
		seen[key] = true
	}
	return nil
}

// sortedScriptBindings returns a copy of bindings in canonical order: by script id, then
// version. The order bindings are given in never changes the signed bytes.
func sortedScriptBindings(bindings []WorkflowScriptBinding) []WorkflowScriptBinding {
	if len(bindings) == 0 {
		return nil
	}
	out := slices.Clone(bindings)
	slices.SortFunc(out, func(a, b WorkflowScriptBinding) int {
		return cmp.Or(cmp.Compare(a.ScriptID, b.ScriptID), cmp.Compare(a.ScriptVersion, b.ScriptVersion))
	})
	return out
}

// WorkflowContent returns the deterministic canonical JSON an operator signs as
// Envelope.Content for w: a fixed key order, no insignificant whitespace and a leading
// "v":1 field.
func WorkflowContent(w WorkflowVersion) ([]byte, error) {
	if err := w.validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(workflowContent{
		V:              workflowContentVersion,
		TenantID:       w.TenantID,
		Name:           w.Name,
		Version:        w.Version,
		ContentHash:    w.ContentHash,
		ScriptBindings: sortedScriptBindings(w.ScriptBindings),
	}); err != nil {
		return nil, fmt.Errorf("%w: encode workflow: %v", ErrInvalidEnvelope, err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// WorkflowEnvelope returns the Envelope an operator signs to publish w. Targets is the
// single tenant ID, so a signature for tenant A cannot validate under tenant B. The
// canonical bytes and challenge hash come from CanonicalBytes and ChallengeHash.
//
// expiresAt bounds the ceremony only (see WorkflowEnvelopeMaxTTL); callers must not
// re-apply it when verifying a stored signature.
func WorkflowEnvelope(w WorkflowVersion, nonce string, expiresAt time.Time) (Envelope, error) {
	content, err := WorkflowContent(w)
	if err != nil {
		return Envelope{}, err
	}
	e := Envelope{
		Content:   content,
		Shell:     WorkflowShell,
		Targets:   []string{w.TenantID},
		Nonce:     nonce,
		ExpiresAt: expiresAt,
	}
	if _, err := CanonicalBytes(e); err != nil {
		return Envelope{}, err
	}
	return e, nil
}
