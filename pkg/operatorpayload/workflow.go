// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package operatorpayload

import (
	"bytes"
	"cmp"
	"crypto/sha256"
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

// ScriptRunWorkflowPrefix prefixes the name of a library script's one-step workflow
// (features/workflow.ScriptRunWorkflowPrefix is this constant). Such a workflow is
// derived from the script library and never published, so a workflow binding never
// names one.
const ScriptRunWorkflowPrefix = "script-run-"

// WorkflowVersion identifies the exact workflow version a tenant publishes. ContentHash
// is the lowercase hex SHA-256 of the canonical YAML of the workflow definition; this
// package takes it as input and does not compute it. ScriptBindings are the library
// script versions the version's script steps reference, each with the approval hash of
// the version it resolved to when the publisher tapped; they are signed with the rest.
// WorkflowBindings are the workflows the version calls, each with the exact version and
// content hash it resolved to when the publisher tapped; they are signed with the rest.
type WorkflowVersion struct {
	TenantID         string
	Name             string
	Version          string
	ContentHash      string
	ScriptBindings   []WorkflowScriptBinding
	WorkflowBindings []WorkflowCallBinding
}

// WorkflowScriptBinding binds one library script reference of a published workflow
// version to the approval hash of the library version it resolved to. ApprovalHash is
// a lowercase hex SHA-256; this package takes it as input and does not compute it.
type WorkflowScriptBinding struct {
	ScriptID      string `yaml:"script_id" json:"script_id"`
	ScriptVersion string `yaml:"script_version" json:"script_version"`
	ApprovalHash  string `yaml:"approval_hash" json:"approval_hash"`
}

// WorkflowCallBinding binds one workflow a published workflow version calls, by name,
// to the exact version it resolved to, that version's canonical content hash and the
// hash of that version's own workflow bindings. ContentHash is a lowercase hex SHA-256;
// this package takes it as input and does not compute it. BindingsHash is
// WorkflowBindingsHash of the workflow bindings the called version's publication held
// when the publisher tapped. A publish ceremony leaves it empty exactly when the called
// version calls no workflow: a binding then signs the bytes it signed before the field
// existed. A binding signed before the field existed has none whatever the called version
// calls, and the features/workflow check refuses it when that version calls workflows.
// Because each binding fixes the workflow bindings of the version it binds, a publication
// fixes the version of every workflow it calls, at every depth.
//
// BindingsHash need not cover the called version's script bindings: a script step names
// an exact script_version in the definition's content (covered by ContentHash), and the
// controller's script library neither changes nor deletes a stored version. If either ever
// changes, the bindings hash must cover the called version's script bindings too.
type WorkflowCallBinding struct {
	Name         string `yaml:"name" json:"name"`
	Version      string `yaml:"version" json:"version"`
	ContentHash  string `yaml:"content_hash" json:"content_hash"`
	BindingsHash string `yaml:"bindings_hash,omitempty" json:"bindings_hash,omitempty"`
}

// WorkflowBindingsHash returns the lowercase hex SHA-256 of the canonical JSON of
// bindings: the list sorted by name, each binding in its fixed key order (bindings_hash
// omitted when empty), no insignificant whitespace. An empty list hashes to "". A list
// a publication could not sign (validateWorkflowBindings) has no hash and fails with
// ErrInvalidEnvelope.
func WorkflowBindingsHash(bindings []WorkflowCallBinding) (string, error) {
	if len(bindings) == 0 {
		return "", nil
	}
	if err := validateWorkflowBindings(bindings); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(sortedWorkflowBindings(bindings)); err != nil {
		return "", fmt.Errorf("%w: encode workflow bindings: %v", ErrInvalidEnvelope, err)
	}
	sum := sha256.Sum256(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	return hex.EncodeToString(sum[:]), nil
}

// workflowContent fixes the key order of the canonical JSON. script_bindings and
// workflow_bindings are omitted when there are none, so a version with neither script
// steps nor workflow calls signs the same bytes it always did.
type workflowContent struct {
	V                int                     `json:"v"`
	TenantID         string                  `json:"tenant_id"`
	Name             string                  `json:"name"`
	Version          string                  `json:"version"`
	ContentHash      string                  `json:"content_hash"`
	ScriptBindings   []WorkflowScriptBinding `json:"script_bindings,omitempty"`
	WorkflowBindings []WorkflowCallBinding   `json:"workflow_bindings,omitempty"`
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
	if err := validateScriptBindings(w.ScriptBindings); err != nil {
		return err
	}
	return validateWorkflowBindings(w.WorkflowBindings)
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

// validateWorkflowBindings rejects a binding with an empty or control-character field,
// a malformed content hash, a malformed non-empty bindings hash or a name in the script-run namespace, and two bindings for
// the same name.
func validateWorkflowBindings(bindings []WorkflowCallBinding) error {
	seen := make(map[string]bool, len(bindings))
	for _, b := range bindings {
		if err := requireWorkflowFields([][2]string{
			{"workflow binding name", b.Name},
			{"workflow binding version", b.Version},
		}); err != nil {
			return err
		}
		if strings.HasPrefix(b.Name, ScriptRunWorkflowPrefix) {
			return fmt.Errorf("%w: workflow binding names a script-run workflow", ErrInvalidEnvelope)
		}
		if !isLowerHexSHA256(b.ContentHash) {
			return fmt.Errorf("%w: workflow binding hash is not a lowercase hex SHA-256", ErrInvalidEnvelope)
		}
		if b.BindingsHash != "" && !isLowerHexSHA256(b.BindingsHash) {
			return fmt.Errorf("%w: workflow binding bindings hash is not a lowercase hex SHA-256", ErrInvalidEnvelope)
		}
		if seen[b.Name] {
			return fmt.Errorf("%w: workflow binding is duplicated", ErrInvalidEnvelope)
		}
		seen[b.Name] = true
	}
	return nil
}

// sortedWorkflowBindings returns a copy of bindings in canonical order, by name. The
// order bindings are given in never changes the signed bytes.
func sortedWorkflowBindings(bindings []WorkflowCallBinding) []WorkflowCallBinding {
	if len(bindings) == 0 {
		return nil
	}
	out := slices.Clone(bindings)
	slices.SortFunc(out, func(a, b WorkflowCallBinding) int { return cmp.Compare(a.Name, b.Name) })
	return out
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
		V:                workflowContentVersion,
		TenantID:         w.TenantID,
		Name:             w.Name,
		Version:          w.Version,
		ContentHash:      w.ContentHash,
		ScriptBindings:   sortedScriptBindings(w.ScriptBindings),
		WorkflowBindings: sortedWorkflowBindings(w.WorkflowBindings),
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
