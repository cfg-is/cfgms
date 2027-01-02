// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package commands

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"

	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// A person's run of a library script (Epic #6900).
//
// A person who runs a library script now signs that exact run:
// operatorpayload.LibraryRunContent of the script_id, the SHA-256 of the script
// bytes, the shell, the parameter values the person gave and the names of the
// parameters the controller fills at dispatch, in an operator envelope with Shell =
// operatorpayload.LibraryRunShell. The proof travels under run_signature_* (X.509)
// or webauthn_*, never under the publisher signature params.
//
// Every steward of this build verifies such a proof before the script starts:
//   - a locked steward requires it (lockedLibraryRunGuards) and refuses a run with
//     controller-filled names, because it runs only values the person signed;
//   - an unlocked steward verifies it when the command carries one, in addition to
//     the publisher signature (verifyLibraryScript). A library command without one
//     (a schedule, an event, a grant) is checked against the publisher signature
//     only, as before.
//
// Controller-filled parameters. The command's parameters param holds every value
// the script is given: the person's signed values and one value for each
// controller-filled name. The controller_parameters param lists those names; it
// enters the rebuilt content, so the person's signature binds it. The steward
// takes the named values out of the delivered set and rebuilds the content from
// the rest, so a value the person did not sign, under any name not listed, breaks
// the signature. A listed name without a delivered value runs without it: the
// person signed the names the controller may fill, not that every device has a
// value (an optional DNA-bound parameter a device lacks gets none, as a run no
// person signed would get none). A locked steward refuses every listed name
// (lockedLibraryRunGuards).

// controllerParametersParam is the params key listing the names of the parameters
// whose values the controller filled at dispatch.
const controllerParametersParam = "controller_parameters"

// personRunProofKeys are the params of a person's run proof. Any one of them
// present makes the command carry a proof, which must then verify in full.
var personRunProofKeys = [...]string{
	"run_signature_algorithm", "run_signature_value", "run_signature_public_key",
	"webauthn_authenticator_data", "webauthn_client_data_json", "webauthn_signature",
	"webauthn_credential_id", "webauthn_manifest",
}

var (
	// errControllerParameters is the refusal for a malformed controller_parameters
	// param. It never echoes a name.
	errControllerParameters = errors.New("invalid controller-filled parameters")
)

// hasPersonRunProof reports whether cmd carries any param of a person's run proof,
// whatever its value.
func hasPersonRunProof(cmd *cpTypes.Command) bool {
	for _, k := range personRunProofKeys {
		if _, present := cmd.Params[k]; present {
			return true
		}
	}
	return false
}

// restorePersonRunScriptID sets script_id to the string the controller sent on an
// execute_script that carries a person's run proof: the run signature binds it as
// that string, and a digits-only one would otherwise arrive decoded as a number. A
// command without a run proof is left as before. The locked path restores it on
// every command (stepOuterSignature).
func restorePersonRunScriptID(signed *cpTypes.SignedCommand) {
	if signed.Command.Type == cpTypes.CommandExecuteScript && hasPersonRunProof(&signed.Command) {
		restoreRawStringParams(signed, []string{"script_id"})
	}
}

// controllerParameterNames reads the controller_parameters param. Absent means
// none. Otherwise it must be a list of strings ([]string, or []interface{} after a
// JSON decode) of at most maxScriptParameters entries; anything else is refused.
// Name rules are applied by operatorpayload.LibraryRunContent.
func controllerParameterNames(cmd *cpTypes.Command) ([]string, error) {
	raw, present := cmd.Params[controllerParametersParam]
	if !present {
		return nil, nil
	}
	var names []string
	switch v := raw.(type) {
	case []string:
		names = v
	case []interface{}:
		names = make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, errControllerParameters
			}
			names = append(names, s)
		}
	default:
		return nil, errControllerParameters
	}
	if len(names) > maxScriptParameters {
		return nil, errControllerParameters
	}
	return names, nil
}

// signedParameters returns the delivered values without the controller-filled
// names: the values the person signed. A listed name may have no delivered value
// (the controller resolved none for this device); a delivered value under a name
// not listed stays among the signed values, so the rebuilt content breaks the
// signature unless the person signed that value.
func signedParameters(delivered map[string]string, names []string) map[string]string {
	if len(names) == 0 {
		return delivered
	}
	signed := maps.Clone(delivered)
	for _, name := range names {
		delete(signed, name)
	}
	return signed
}

// libraryRunContentOf rebuilds the content a person signed for cmd's library run
// from what the steward will run: the script_id, the SHA-256 of the decoded
// script_content, the shell, the delivered parameters (as bindScriptParameters
// hands them to the script) less the controller-filled names, and those names.
func libraryRunContentOf(cmd *cpTypes.Command) ([]byte, error) {
	scriptID, _ := cmd.Params["script_id"].(string)
	shell := stringParam(cmd, "shell")
	switch shell {
	case operatorpayload.ActionShell, operatorpayload.TerminalShell, operatorpayload.WorkflowShell, operatorpayload.LibraryRunShell,
		operatorpayload.TableOpeningShell:
		return nil, fmt.Errorf("%w: shell %q is not a script shell", ErrUnauthenticatedCommand, shell)
	}
	content, err := base64.StdEncoding.DecodeString(stringParam(cmd, "script_content"))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid script_content encoding", ErrUnauthenticatedCommand)
	}
	delivered := map[string]string{}
	if raw, present := cmd.Params["parameters"]; present {
		p, ok := scriptParameterStrings(raw)
		if !ok || len(p) > maxScriptParameters {
			return nil, fmt.Errorf("%w: %w", ErrUnauthenticatedCommand, errInvalidScriptParameters)
		}
		delivered = p
	}
	names, err := controllerParameterNames(cmd)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnauthenticatedCommand, err)
	}
	signed := signedParameters(delivered, names)
	sum := sha256.Sum256(content)
	runContent, err := operatorpayload.LibraryRunContent(operatorpayload.LibraryRun{
		ScriptID:             scriptID,
		ScriptSHA256:         hex.EncodeToString(sum[:]),
		Shell:                shell,
		Parameters:           signed,
		ControllerParameters: names,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: library run cannot be canonicalised: %w", ErrUnauthenticatedCommand, err)
	}
	return runContent, nil
}

// verifyPersonRun verifies a person's run signature on a library script: the
// content rebuilt by libraryRunContentOf, in an envelope with Shell =
// operatorpayload.LibraryRunShell, through the shared routine (the handler's
// operator trust, roster, revocation, target binding, expiry, single-use nonce),
// reading the X.509 proof from runProofKeys only. A locked handler verifies under
// the baked root its command chain selected; an unlocked one under its controller
// CA roots and revocation verifier, as for an inline script. Every failure wraps
// ErrUnauthenticatedCommand.
func (h *Handler) verifyPersonRun(cmd *cpTypes.Command) error {
	runContent, err := libraryRunContentOf(cmd)
	if err != nil {
		return err
	}
	return h.verifyOperatorEnvelopeWith(cmd, runContent, operatorpayload.LibraryRunShell, runProofKeys)
}
