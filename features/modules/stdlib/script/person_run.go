// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package script

import (
	"encoding/json"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// MetaPersonRunSignature is the queue-entry Metadata key that carries a person's
// signature over a run now of a library script (Epic #6900), as JSON of a
// PersonRunSignature. Only the workflow run step writes it, on the entries of a
// person's top-level run now of the script's own script-run workflow. The
// dispatcher reads it for every target, sends the proof under the steward's
// run-signature params, never under the publisher signature params, and never
// re-queues an entry that records it.
const MetaPersonRunSignature = "person_run_signature"

// PersonRunSignature is what one queue entry records about the person's run
// signature: the verified signature, whether the script version declares a
// DNA-bound parameter (whose per-device value cannot be signed), and, for a
// WebAuthn proof, the signed roster manifest the target steward verifies it
// against.
type PersonRunSignature struct {
	business.RunSignature
	DNABound         bool   `json:"dna_bound,omitempty"`
	WebAuthnManifest string `json:"webauthn_manifest,omitempty"`
}

// StampPersonRunSignature records sig on a queue entry's metadata. A nil sig
// records nothing.
func StampPersonRunSignature(metadata map[string]interface{}, sig *PersonRunSignature) {
	if sig == nil || metadata == nil {
		return
	}
	b, err := json.Marshal(sig)
	if err != nil {
		return
	}
	metadata[MetaPersonRunSignature] = string(b)
}

// PersonRunSignature returns the person's run signature the entry records, and
// whether it records a readable one.
func (e *QueuedExecution) PersonRunSignature() (*PersonRunSignature, bool) {
	if e == nil {
		return nil, false
	}
	raw, _ := e.Metadata[MetaPersonRunSignature].(string)
	if raw == "" {
		return nil, false
	}
	var sig PersonRunSignature
	if err := json.Unmarshal([]byte(raw), &sig); err != nil || sig.ScriptID == "" || sig.Nonce == "" {
		return nil, false
	}
	return &sig, true
}
