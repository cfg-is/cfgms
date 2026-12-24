// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// A person's run now of a library script carries that person's signature over the exact
// run (Epic #6900). The controller builds the envelope (the library-run envelope route for
// a local X.509 signature, the sign ceremony for a passkey); cfg checks that it is the run
// the person asked for before anything is signed, and sends the proof as the execute
// request's run_signature.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

const libraryRunEnvelopePath = "/api/v1/operator-payload/library-run/envelope"

// stewardRunPasskey is the value of `cfg steward run-script --passkey`.
var stewardRunPasskey bool

func init() {
	stewardRunScriptCmd.Flags().BoolVar(&stewardRunPasskey, "passkey", false, "Sign the run with a passkey from a software authenticator instead of the X.509 signing credential; requires --authenticator")
	stewardRunScriptCmd.Flags().StringVar(&signingCredentialSelector, "signing-credential", "", signingCredentialFlagUsage)
}

// librarySignRequest is the body of the library-run envelope and sign begin requests.
type librarySignRequest struct {
	Selector   string         `json:"selector"`
	LibraryRun libraryRunName `json:"library_run"`
}

// libraryRunName names the run to sign: the script, its exact version and the parameter
// values the person gives.
type libraryRunName struct {
	ScriptID   string            `json:"script_id"`
	Version    string            `json:"version"`
	Parameters map[string]string `json:"parameters,omitempty"`
}

// runSignature is the run_signature field of the execute request: the coordinates of the
// signed envelope and exactly one proof.
type runSignature struct {
	Targets   []string              `json:"targets"`
	Nonce     string                `json:"nonce"`
	ExpiresAt string                `json:"expires_at"`
	X509      *commandSignature     `json:"x509,omitempty"`
	WebAuthn  *passkeyWebAuthnProof `json:"webauthn,omitempty"`
}

func newRunSignature(env operatorpayload.Envelope) *runSignature {
	return &runSignature{Targets: env.Targets, Nonce: env.Nonce, ExpiresAt: env.ExpiresAt.UTC().Format(time.RFC3339)}
}

// signLibraryRun signs the run req names, with a passkey when passkey is set and with the
// X.509 signing credential otherwise. query is the ?tenant= / ?origin= of the execute
// request; resolvedIDs are the stewards this CLI resolved and confirmed, nil when it may
// not list stewards.
func signLibraryRun(ctx context.Context, client *APIClient, req librarySignRequest, query string, resolvedIDs []string, passkey bool) (*runSignature, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to encode sign request: %w", err)
	}
	if passkey {
		return passkeySignLibraryRun(ctx, client, req.LibraryRun, body, query, resolvedIDs)
	}
	return x509SignLibraryRun(ctx, client, req.LibraryRun, body, query, resolvedIDs)
}

func x509SignLibraryRun(ctx context.Context, client *APIClient, run libraryRunName, body []byte, query string, resolvedIDs []string) (*runSignature, error) {
	// Loaded before the envelope is asked for, so a missing credential is said at once.
	if _, _, err := loadSigningCredential(); err != nil {
		return nil, fmt.Errorf("run-script signs the run with your operator signing credential, or with a passkey (--passkey --authenticator <name>); nothing was run: %w", err)
	}
	var out struct {
		Envelope passkeySignedEnvelope `json:"envelope"`
	}
	if err := client.signStep(ctx, libraryRunEnvelopePath+query, body, "library run envelope", &out); err != nil {
		return nil, err
	}
	env := out.Envelope.envelope()
	if err := checkLibraryRunEnvelope(env, run, resolvedIDs); err != nil {
		return nil, err
	}
	proof, err := signEnvelope(env)
	if err != nil {
		return nil, err
	}
	sig := newRunSignature(env)
	sig.X509 = proof
	return sig, nil
}

func passkeySignLibraryRun(ctx context.Context, client *APIClient, run libraryRunName, body []byte, query string, resolvedIDs []string) (*runSignature, error) {
	auth, err := loadSelectedSoftAuthenticator(ctx)
	if err != nil {
		return nil, err
	}
	var begin passkeySignBeginResponse
	if err := client.signStep(ctx, operatorPayloadSignBeginPath+query, body, "passkey sign begin", &begin); err != nil {
		return nil, err
	}
	env := begin.Envelope.envelope()
	if err := checkLibraryRunEnvelope(env, run, resolvedIDs); err != nil {
		return nil, err
	}
	if err := checkPasskeyBeginChallenge(&begin); err != nil {
		return nil, err
	}
	assertion, err := auth.Assert(begin.Assertion)
	if err != nil {
		return nil, fmt.Errorf("passkey signing refused: %w", err)
	}
	proof, err := client.passkeySignFinish(ctx, assertion)
	if err != nil {
		return nil, err
	}
	sig := newRunSignature(env)
	sig.WebAuthn = proof
	return sig, nil
}

// checkLibraryRunEnvelope refuses an envelope that is not the run the person asked for:
// another shell, an execution context, no targets, targets other than exactly the resolved
// stewards, or content that is not the canonical library run of this script with the given
// parameter values. With nil resolvedIDs (no steward:list, --yes) there is no list to
// compare the targets with: the number of devices signed for is printed.
func checkLibraryRunEnvelope(env operatorpayload.Envelope, run libraryRunName, resolvedIDs []string) error {
	if env.Shell != operatorpayload.LibraryRunShell {
		return errors.New("refusing to sign: the controller's envelope is not a library script run")
	}
	if env.ExecutionContext != "" {
		return errors.New("refusing to sign: the controller's envelope sets an execution context this command did not request")
	}
	if err := checkLibraryRunTargets(env.Targets, resolvedIDs); err != nil {
		return err
	}
	signed, err := decodeLibraryRun(env.Content)
	if err != nil {
		return err
	}
	if err := checkLibraryRunContent(signed, run); err != nil {
		return err
	}
	if resolvedIDs == nil {
		fmt.Fprintf(os.Stderr, "signing the run for %d device(s) the controller resolved\n", len(env.Targets))
	}
	return nil
}

// checkLibraryRunTargets requires signed targets and, when the stewards were listed, exactly
// the resolved ones.
func checkLibraryRunTargets(targets, resolvedIDs []string) error {
	if resolvedIDs == nil && len(targets) > 0 {
		return nil
	}
	if err := checkPasskeyBeginTargets(targets, resolvedIDs); err != nil {
		return err
	}
	for _, id := range resolvedIDs {
		if !slices.Contains(targets, id) {
			return fmt.Errorf("refusing to sign: the controller's envelope leaves out steward %q, which this command resolved", escapeControl(id))
		}
	}
	return nil
}

// checkLibraryRunContent requires signed to name the script and every given parameter
// value. Parameters the person did not give are the script's declared defaults; they are
// printed, since the signature covers them.
func checkLibraryRunContent(signed operatorpayload.LibraryRun, run libraryRunName) error {
	if signed.ScriptID != run.ScriptID {
		return fmt.Errorf("refusing to sign: the controller's envelope names script %q, not %q", escapeControl(signed.ScriptID), run.ScriptID)
	}
	for name, value := range run.Parameters {
		if got, ok := signed.Parameters[name]; !ok || got != value {
			return fmt.Errorf("refusing to sign: the controller's envelope does not carry parameter %q with the value given", escapeControl(name))
		}
	}
	var defaults []string
	for name, value := range signed.Parameters {
		if _, given := run.Parameters[name]; !given {
			defaults = append(defaults, escapeControl(name)+"="+escapeControl(value))
		}
	}
	if len(defaults) > 0 {
		sort.Strings(defaults)
		fmt.Fprintf(os.Stderr, "the signature also covers these declared defaults: %s\n", strings.Join(defaults, ", "))
	}
	return nil
}

// decodeLibraryRun reads the signed content of a library run and refuses anything but its
// canonical form (operatorpayload.LibraryRunContent), so no field goes unread.
func decodeLibraryRun(content []byte) (operatorpayload.LibraryRun, error) {
	var wire struct {
		V                    int               `json:"v"`
		ScriptID             string            `json:"script_id"`
		ScriptSHA256         string            `json:"script_sha256"`
		Shell                string            `json:"shell"`
		Parameters           map[string]string `json:"parameters"`
		ControllerParameters []string          `json:"controller_parameters"`
	}
	refused := errors.New("refusing to sign: the controller's envelope content is not a canonical library run")
	if err := json.Unmarshal(content, &wire); err != nil {
		return operatorpayload.LibraryRun{}, refused
	}
	run := operatorpayload.LibraryRun{
		ScriptID: wire.ScriptID, ScriptSHA256: wire.ScriptSHA256, Shell: wire.Shell,
		Parameters: wire.Parameters, ControllerParameters: wire.ControllerParameters,
	}
	canonical, err := operatorpayload.LibraryRunContent(run)
	if err != nil || !bytes.Equal(canonical, content) {
		return operatorpayload.LibraryRun{}, refused
	}
	return run, nil
}
