// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package commands

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cfgis/cfgms/features/steward/operatorroster"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// verifyOperatorEnvelope is the one steward-side routine that verifies an
// operator-signed envelope, for every privileged command that carries one
// (execute_script inline commands and steward actions).
//
// The signed envelope is reconstructed from content and shell plus the command's
// targets, nonce and expires_at params. It is verified under either credential type —
// X.509 (signature_algorithm, signature_value, signature_public_key) or WebAuthn
// (webauthn_authenticator_data, webauthn_client_data_json, webauthn_signature,
// webauthn_credential_id, webauthn_manifest) — through verifyX509OperatorSignature or
// verifyWebAuthnOperatorSignature. It then enforces that this steward's ID is in the
// signed targets, that the envelope has not expired, and single use of the nonce via
// envelopeNonceCache.
//
// shell is part of the signed canonical bytes, so an envelope signed for one purpose
// (a script shell, or operatorpayload.ActionShell) does not verify under another.
// The execution context is part of the signed bytes too: it is rebuilt from the
// command's execution_context param (a string; absent means empty), so a delivered
// run-as context the operator did not sign fails signature verification, and a
// non-string value is refused. steward_action and open_terminal carry none and verify
// with an empty context.
//
// Every failure wraps ErrUnauthenticatedCommand.
func (h *Handler) verifyOperatorEnvelope(cmd *cpTypes.Command, content []byte, shell string) error {
	return h.verifyOperatorEnvelopeWith(cmd, content, shell, inlineProofKeys)
}

// verifyOperatorEnvelopeWith is verifyOperatorEnvelope with the X.509 proof read
// from the params keys names. A locked library run passes runProofKeys, because on
// a library command the inline keys carry the publisher's script signature.
func (h *Handler) verifyOperatorEnvelopeWith(cmd *cpTypes.Command, content []byte, shell string, keys x509ProofKeys) error {
	proof, err := readOperatorProof(cmd, keys)
	if err != nil {
		return err
	}
	envelope, err := proof.envelope(cmd, content, shell)
	if err != nil {
		return err
	}

	roots, intermediates, revocation, err := h.operatorTrust(cmd)
	if err != nil {
		return err
	}
	if proof.hasSig {
		err = h.verifyX509OperatorSignature(roots, intermediates, revocation, envelope, shell,
			proof.sigAlgorithm, proof.sigValue, proof.sigPublicKey)
	} else {
		err = h.verifyWebAuthnOperatorSignature(roots, intermediates, envelope,
			proof.webauthnAuthDataB64, proof.webauthnClientDataB64, proof.webauthnSigB64, proof.webauthnCredIDB64, proof.webauthnManifestJSON)
	}
	if err != nil {
		if errors.Is(err, operatorroster.ErrRevocationStateUnknown) {
			h.reportRevocationStateUnknown(cmd)
		}
		return err
	}
	return h.checkEnvelopeBinding(envelope)
}

// HasX509OperatorProof reports whether signed is of a type that carries an operator
// envelope and has an X.509 proof in it, so that HandleCommand checks an operator
// certificate for revocation. It verifies nothing and changes nothing in signed.
func HasX509OperatorProof(signed *cpTypes.SignedCommand) bool {
	keys := inlineProofKeys
	switch signed.Command.Type {
	case cpTypes.CommandStewardAction, cpTypes.CommandOpenTerminal:
	case cpTypes.CommandExecuteScript:
		if wireParam(signed, "script_id") != "" {
			keys = runProofKeys
		}
	default:
		return false
	}
	return keys.allSet(func(key string) string { return wireParam(signed, key) })
}

// wireParam returns the string the controller sent for key (restoreRawStringParams), or
// the param of a command built in process.
func wireParam(signed *cpTypes.SignedCommand, key string) string {
	if signed.RawParams != nil {
		return signed.RawParams[key]
	}
	return stringParam(&signed.Command, key)
}

// PrecheckOrigin applies three checks of HandleCommand that record nothing: the
// controller's signature, the steward ID and the age of the command. A caller that holds
// a command before HandleCommand uses it, so that only a command of the controller for
// this steward is held. Without a verifier no command passes.
func (h *Handler) PrecheckOrigin(signed *cpTypes.SignedCommand) error {
	if !h.HasVerifier() {
		return fmt.Errorf("%w: no verifier is configured", ErrUnauthenticatedCommand)
	}
	if err := h.verifyCommandSignature(signed); err != nil {
		return err
	}
	return h.checkAddressAndAge(&signed.Command)
}

// revocationStateUnknownReason is the Details["reason"] of the status event emitted when an
// X.509 operator payload is refused because the steward cannot say whether the signing
// certificate has been revoked.
const revocationStateUnknownReason = "operator_revocation_state_unknown"

// reportRevocationStateUnknown publishes a status event so a steward refusing X.509 operator
// payloads for lack of fresh revocation state is visible fleet-side, not only in the failed
// command's own result. The event carries no certificate material.
func (h *Handler) reportRevocationStateUnknown(cmd *cpTypes.Command) {
	h.sendStatus(context.Background(), &cpTypes.Event{
		ID:        newEventID(),
		Type:      cpTypes.EventError,
		StewardID: h.stewardID,
		CommandID: cmd.ID,
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"reason": revocationStateUnknownReason,
			"error":  "operator payload refused: revocation state unknown or stale",
		},
	})
}

// operatorProof is the credential half of an operator envelope as it arrives in
// command params.
type operatorProof struct {
	sigAlgorithm, sigValue, sigPublicKey string
	hasSig                               bool

	webauthnAuthDataB64, webauthnClientDataB64, webauthnSigB64, webauthnCredIDB64, webauthnManifestJSON string
}

// x509ProofKeys names the three params that carry an X.509 operator proof.
type x509ProofKeys struct {
	algorithm, value, publicKey string
}

// allSet reports whether param returns a value for each of the three.
func (k x509ProofKeys) allSet(param func(key string) string) bool {
	return param(k.algorithm) != "" && param(k.value) != "" && param(k.publicKey) != ""
}

// inlineProofKeys carry the X.509 proof of an inline script, a steward action and
// a terminal.
var inlineProofKeys = x509ProofKeys{
	algorithm: "signature_algorithm", value: "signature_value", publicKey: "signature_public_key",
}

// runProofKeys carry the X.509 proof of a person's run signature on a library
// script. They are distinct from inlineProofKeys because a library command already
// carries the publisher's script signature under those keys, so a publisher
// signature can never stand in for a person's run signature. The WebAuthn keys and
// targets, nonce and expires_at are shared: a library command never carried them.
var runProofKeys = x509ProofKeys{
	algorithm: "run_signature_algorithm", value: "run_signature_value", publicKey: "run_signature_public_key",
}

// readOperatorProof extracts the X.509 proof (from the params keys names) or the
// WebAuthn proof; neither present is an unauthenticated command.
func readOperatorProof(cmd *cpTypes.Command, keys x509ProofKeys) (*operatorProof, error) {
	p := &operatorProof{
		sigAlgorithm:          stringParam(cmd, keys.algorithm),
		sigValue:              stringParam(cmd, keys.value),
		sigPublicKey:          stringParam(cmd, keys.publicKey),
		webauthnAuthDataB64:   stringParam(cmd, "webauthn_authenticator_data"),
		webauthnClientDataB64: stringParam(cmd, "webauthn_client_data_json"),
		webauthnSigB64:        stringParam(cmd, "webauthn_signature"),
		webauthnCredIDB64:     stringParam(cmd, "webauthn_credential_id"),
		webauthnManifestJSON:  stringParam(cmd, "webauthn_manifest"),
	}
	p.hasSig = hasX509ProofKeys(cmd, keys)
	if !p.hasSig && !hasWebAuthnProof(cmd) {
		return nil, ErrUnauthenticatedCommand
	}
	return p, nil
}

// operatorProofParamKeys are the params the envelope readers take as strings.
var operatorProofParamKeys = [...]string{
	"webauthn_authenticator_data", "webauthn_client_data_json", "webauthn_signature",
	"webauthn_credential_id", "webauthn_manifest",
	"signature_algorithm", "signature_value", "signature_public_key",
	"run_signature_algorithm", "run_signature_value", "run_signature_public_key",
	"nonce", "expires_at",
}

// restoreOperatorProofParams sets each operator-proof param in signed.Command.Params
// to the string the controller sent. The transport decode replaces a param value that
// parses as JSON with the decoded value, so the signed manifest arrives as a map and a
// digits-only nonce as a number, and the string readers would see neither.
// signed.RawParams holds the undecoded strings and is the form the outer command
// signature is computed over; both call sites run this after that check. A command
// built in process has no RawParams and is left unchanged.
func restoreOperatorProofParams(signed *cpTypes.SignedCommand) {
	restoreRawStringParams(signed, operatorProofParamKeys[:])
}

// restoreRawStringParams sets each of keys that the controller sent in
// signed.Command.Params to its undecoded wire string from signed.RawParams. A
// command without RawParams is left unchanged.
func restoreRawStringParams(signed *cpTypes.SignedCommand, keys []string) {
	if signed.RawParams == nil {
		return
	}
	for _, key := range keys {
		raw, sent := signed.RawParams[key]
		if !sent {
			continue
		}
		if signed.Command.Params == nil {
			signed.Command.Params = make(map[string]interface{}, len(keys))
		}
		signed.Command.Params[key] = raw
	}
}

// envelope rebuilds the signed envelope from content, shell and the command's
// targets, nonce, expires_at and execution_context params.
func (p *operatorProof) envelope(cmd *cpTypes.Command, content []byte, shell string) (operatorpayload.Envelope, error) {
	expiresAt, err := time.Parse(time.RFC3339, stringParam(cmd, "expires_at"))
	if err != nil {
		return operatorpayload.Envelope{}, fmt.Errorf("%w: missing or invalid operator envelope expiry", ErrUnauthenticatedCommand)
	}
	executionContext := ""
	if v, present := cmd.Params["execution_context"]; present {
		s, ok := v.(string)
		if !ok {
			return operatorpayload.Envelope{}, fmt.Errorf("%w: execution_context must be a string", ErrUnauthenticatedCommand)
		}
		executionContext = s
	}
	return operatorpayload.Envelope{
		Content:          content,
		Shell:            shell,
		Targets:          extractStringSlice(cmd.Params["targets"]),
		Nonce:            stringParam(cmd, "nonce"),
		ExpiresAt:        expiresAt,
		ExecutionContext: executionContext,
	}, nil
}

// checkEnvelopeBinding applies, after the signature verified:
//   - target-set binding (Issue #3694): this steward's own ID must be among the
//     resolved, signed target list, so a legitimately-signed envelope re-addressed
//     to a different target set in transit does not authorize execution here;
//   - expiry (Issue #3694): an envelope past its bound validity window is rejected;
//   - nonce replay (Issue #3694): single-use, independent of the outer
//     SignedCommand's own replay window (handler.go's replayCache, keyed by
//     cmd.ID). A captured operator-signed envelope re-wrapped in a fresh outer
//     command (new ID, new timestamp) is still caught here because the nonce is
//     bound into what the operator actually signed.
func (h *Handler) checkEnvelopeBinding(envelope operatorpayload.Envelope) error {
	if !slices.Contains(envelope.Targets, h.stewardID) {
		return fmt.Errorf("%w: steward is not in the signed target list", ErrUnauthenticatedCommand)
	}
	if time.Now().After(envelope.ExpiresAt) {
		return fmt.Errorf("%w: operator envelope has expired", ErrUnauthenticatedCommand)
	}
	if !h.envelopeNonceCache.Add(envelope.Nonce) {
		return fmt.Errorf("%w: operator envelope nonce already used", ErrUnauthenticatedCommand)
	}
	return nil
}
