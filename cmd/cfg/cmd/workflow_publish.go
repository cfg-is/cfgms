// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	wfpkg "github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/softauthn"
)

// maxWorkflowPublishResponseBytes bounds every publish-ceremony response body read.
const maxWorkflowPublishResponseBytes = 1 << 20

// workflowPublishJSON is the --json flag of cfg workflow publish.
var workflowPublishJSON bool

// workflowPublishCmd drives the publish ceremony for one stored workflow version.
var workflowPublishCmd = &cobra.Command{
	Use:   "publish <id> <version>",
	Short: "Publish one stored workflow version with a software authenticator",
	Long: `Publish one stored workflow version by driving the controller's publish ceremony
(POST /api/v1/workflows/{id}/versions/{version}/publish/begin and /finish) with a
software authenticator, then print the resulting publication: name, version,
content hash, signer and, for each workflow the version calls, the version of that
workflow the publication signs ("Calls: <name> <version>").

The controller only accepts a publish ceremony over a passkey-authenticated web
session, so --authenticator (or CFGMS_AUTHENTICATOR) is required: the command uses
that authenticator's stored session (logging in when there is none or it has
lapsed) and signs the challenge exactly as the controller issued it. The session
stays stored for later commands; 'cfg disconnect --authenticator <name>' ends it.
The authenticator's account must hold
workflow:publish for the workflow's tenant.

The printed content hash is the canonical hash of the version the controller will
publish. Compare it with the hash you expect. The signature covers that hash, the
tenant, the workflow name and the version. It also covers, for each library script
version the version's script steps reference, that script version's approval hash in
the workflow's tenant. The command does not print these script bindings. It also
covers, for each workflow the version calls (at any depth of its definition), the version and content hash
of the highest version of that workflow stored in the tenant that is not deprecated and
whose own publication verifies and, when that version calls workflows itself, the hash of
its own workflow bindings (bindings_hash, in the --json output only). Before it signs, the command prints these called
versions under "Signing this publication also approves:" (on stderr with --json), and
prints them again with the publication. A script step whose script version is not in the
tenant's library, or that names no version, is refused at begin
(SCRIPT_REFERENCE_UNRESOLVED). Publishing refuses a call it cannot bind: a called
workflow with no such version, a call by path, a call that names no workflow, a
script's run workflow name, or more than 64 distinct called workflows is refused at begin (WORKFLOW_REFERENCE_UNRESOLVED): publish the called workflow first.
When the controller cannot check the publication of a version of a called workflow that it
would bind, it refuses at begin (WORKFLOW_REFERENCE_UNCHECKED, which names that version) and
binds no older version instead: try again, or publish the called workflow again first.
Publishing a called version again with other workflow bindings stops the published
callers that bind it, directly or through other workflows, until each is published
again. Before it signs, the command names them, in the order to publish them, and marks
those an enabled trigger pins (on stderr with --json); it says so when the controller
could not check this. The publish is not refused for them.
A version edited, a referenced script version changed, a newer version of a called
workflow published or a called version published again with other workflow bindings
between begin and finish is refused by the controller
(VERSION_CHANGED; a reference that no longer resolves at finish is
SCRIPT_REFERENCE_UNRESOLVED or WORKFLOW_REFERENCE_UNRESOLVED, and a called workflow whose
publication cannot be checked at finish is WORKFLOW_REFERENCE_UNCHECKED) and nothing is published.
A calling version published before called workflow versions were signed must be
published again before a person can run it. A run calls each workflow at the version its
publication binds; triggers, automation grants and shares refuse a calling version until
its publication binds the workflows it calls.

Examples:
  cfg workflow publish my-workflow 1.2.0 --authenticator agent-1
  cfg workflow publish my-workflow 1.2.0 --authenticator agent-1 --json`,
	Args: cobra.ExactArgs(2),
	RunE: runWorkflowPublish,
}

func init() {
	workflowPublishCmd.Flags().StringVar(&workflowURL, "url", "", "Controller API URL; must be omitted or equal the authenticator's controller (env: CFGMS_API_URL)")
	workflowPublishCmd.Flags().StringVar(&workflowServerName, "server-name", "", "Override TLS server name for certificate verification")
	workflowPublishCmd.Flags().BoolVar(&workflowPublishJSON, "json", false, "Print the publication as JSON")
	workflowCmd.AddCommand(workflowPublishCmd)
}

// workflowPublishBeginResponse is the data of the publish/begin API envelope.
type workflowPublishBeginResponse struct {
	// Assertion is the WebAuthn request options exactly as the controller issued them.
	Assertion   json.RawMessage `json:"assertion"`
	Name        string          `json:"name"`
	Version     string          `json:"version"`
	ContentHash string          `json:"content_hash"`
	// WorkflowBindings are the called workflow versions the assertion signs.
	WorkflowBindings []wfpkg.WorkflowBinding `json:"workflow_bindings"`
	// StoppedCallers are the published callers this publish stops until each is
	// published again, in that order. A controller that does not report them sends none.
	StoppedCallers            []wfpkg.StoppedCaller `json:"stopped_callers"`
	StoppedCallersUnavailable bool                  `json:"stopped_callers_unavailable"`
}

// workflowPublishResult is the publication the controller returns from publish/finish.
type workflowPublishResult struct {
	Name            string    `json:"name"`
	Version         string    `json:"version"`
	ContentHash     string    `json:"content_hash"`
	SignerAccountID string    `json:"signer_account_id"`
	SignedAt        time.Time `json:"signed_at"`
	// WorkflowBindings are the called workflow versions the publication binds.
	WorkflowBindings []wfpkg.WorkflowBinding `json:"workflow_bindings"`
}

// errWorkflowPublishNeedsAuthenticator is returned, before any network call, when no
// authenticator is selected.
var errWorkflowPublishNeedsAuthenticator = errors.New(
	"cfg workflow publish requires --authenticator <name> (or " + authenticatorEnvVar + "): " +
		"the controller accepts a publish ceremony only over a passkey-authenticated web session, " +
		"which an mTLS bundle or bearer session token cannot provide")

func runWorkflowPublish(cmd *cobra.Command, args []string) error {
	name := selectedAuthenticator()
	if name == "" {
		return errWorkflowPublishNeedsAuthenticator
	}
	workflowName, version, err := parseWorkflowPublishArgs(args[0], args[1])
	if err != nil {
		return err
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	// Load the authenticator before logging in: a missing or unregistered record
	// is refused without any network call.
	rec, err := loadRegisteredAuthenticator(ctx, name)
	if err != nil {
		return err
	}
	auth, err := rec.authenticator()
	if err != nil {
		return err
	}
	client, err := getWorkflowClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	// The called workflow versions begin names are printed before anything is signed:
	// on stdout as text, on stderr with --json so stdout stays one JSON document.
	announce := cmd.OutOrStdout()
	if workflowPublishJSON {
		announce = cmd.ErrOrStderr()
	}
	result, err := publishWorkflowVersion(ctx, client, auth, workflowName, version, announce)
	if err != nil {
		return err
	}
	return writeWorkflowPublishResult(cmd.OutOrStdout(), result, workflowPublishJSON)
}

// parseWorkflowPublishArgs validates the workflow name and semantic version. Both are
// bounded here and escaped again when the request path is built.
func parseWorkflowPublishArgs(id, version string) (string, string, error) {
	if !workflowNameRE.MatchString(id) {
		return "", "", fmt.Errorf("workflow name %q invalid: must match %s", id, workflowNameRE.String())
	}
	sv, err := wfpkg.ParseSemanticVersion(version)
	if err != nil {
		return "", "", fmt.Errorf("workflow version %q invalid: must be MAJOR.MINOR.PATCH", version)
	}
	return id, sv.String(), nil
}

// workflowPublishPath returns the publish ceremony path for step ("begin" or "finish").
func workflowPublishPath(name, version, step string) string {
	return "/api/v1/workflows/" + url.PathEscape(name) + "/versions/" + url.PathEscape(version) + "/publish/" + step
}

// publishWorkflowVersion runs the begin and finish steps over client's web session.
// The assertion is made over the begin options exactly as issued. Before signing, the
// workflow versions begin says the publication binds, and the published callers it says
// this publish stops, are written to announce.
func publishWorkflowVersion(ctx context.Context, client *APIClient, auth *softauthn.Authenticator, name, version string, announce io.Writer) (*workflowPublishResult, error) {
	return publishWorkflowVersionExpecting(ctx, client, auth, name, version, "", announce)
}

// publishWorkflowVersionExpecting is publishWorkflowVersion that, when wantHash is set,
// refuses to sign unless begin reports exactly that content hash.
func publishWorkflowVersionExpecting(ctx context.Context, client *APIClient, auth *softauthn.Authenticator, name, version, wantHash string, announce io.Writer) (*workflowPublishResult, error) {
	begin, err := workflowPublishBegin(ctx, client, name, version)
	if err != nil {
		return nil, err
	}
	if err := checkPublishBegin(begin, name, version, wantHash); err != nil {
		return nil, err
	}
	if err := writeWorkflowPublishNotice(announce, begin); err != nil {
		return nil, err
	}
	assertion, err := auth.Assert(begin.Assertion)
	if err != nil {
		return nil, fmt.Errorf("publish refused by the authenticator: %w", err)
	}
	result, err := workflowPublishFinish(ctx, client, name, version, assertion)
	if err != nil {
		return nil, err
	}
	if err := checkPublishResult(begin, result); err != nil {
		return nil, err
	}
	return result, nil
}

// checkPublishBegin refuses, before anything is signed, a begin answer for another
// version than the one named, one without a content hash, or, when wantHash is set, one
// for other content.
func checkPublishBegin(begin *workflowPublishBeginResponse, name, version, wantHash string) error {
	if begin.Name != name || begin.Version != version {
		return fmt.Errorf("publish refused: the controller began a ceremony for %s %s, not %s %s",
			logging.SanitizeLogValue(begin.Name), logging.SanitizeLogValue(begin.Version), name, version)
	}
	if begin.ContentHash == "" {
		return errors.New("publish refused: the controller did not report the content hash of the version")
	}
	if wantHash != "" && begin.ContentHash != wantHash {
		return fmt.Errorf("publish refused: the controller began a ceremony for content %s, not the content %s that was read; nothing was signed",
			logging.SanitizeLogValue(begin.ContentHash), logging.SanitizeLogValue(wantHash))
	}
	return nil
}

// checkPublishResult refuses a finish answer that reports other content than begin
// announced. The signature the controller verified covered begin's hash and called
// workflow versions; a different hash or other bindings here mean the controller
// published something other than what it announced.
func checkPublishResult(begin *workflowPublishBeginResponse, result *workflowPublishResult) error {
	if result.ContentHash != begin.ContentHash {
		return fmt.Errorf("publish result is inconsistent: begin reported content hash %s but finish reported %s",
			logging.SanitizeLogValue(begin.ContentHash), logging.SanitizeLogValue(result.ContentHash))
	}
	if !slices.Equal(result.WorkflowBindings, begin.WorkflowBindings) {
		return errors.New("publish result is inconsistent: finish reported other called workflow versions than begin")
	}
	return nil
}

// writeWorkflowPublishNotice prints, before the signature, each called workflow version
// the signature approves and each published caller this publish stops. A publish with
// neither prints nothing. When the lines cannot be written, nothing is signed.
func writeWorkflowPublishNotice(w io.Writer, begin *workflowPublishBeginResponse) error {
	var out strings.Builder
	if len(begin.WorkflowBindings) > 0 {
		out.WriteString("Signing this publication also approves:\n")
		writeCallsLines(&out, begin.WorkflowBindings)
	}
	writeStoppedCallerLines(&out, begin.StoppedCallers, begin.StoppedCallersUnavailable)
	if out.Len() == 0 {
		return nil
	}
	if _, err := io.WriteString(w, out.String()); err != nil {
		return errors.New("publish refused: what the publication approves and stops could not be shown; nothing was signed")
	}
	return nil
}

// writeStoppedCallerLines appends the published callers the publish stops, and what the
// controller could not check about them.
func writeStoppedCallerLines(out *strings.Builder, stopped []wfpkg.StoppedCaller, unavailable bool) {
	if len(stopped) == 0 {
		if unavailable {
			out.WriteString("Which published callers this publish stops could not be checked.\n")
		}
		return
	}
	out.WriteString("This publish stops these published callers until each is published again, in this order:\n")
	for _, c := range stopped {
		mark := ""
		if c.EnabledTrigger {
			mark = " (has an enabled trigger)"
		}
		fmt.Fprintf(out, "  %s %s%s\n", escapeControl(c.Name), escapeControl(c.Version), mark)
	}
	if unavailable {
		out.WriteString("Whether they have an enabled trigger could not be checked.\n")
	}
}

// workflowPublishBegin calls publish/begin and decodes its data.
func workflowPublishBegin(ctx context.Context, client *APIClient, name, version string) (*workflowPublishBeginResponse, error) {
	resp, err := client.doRequest(ctx, http.MethodPost, workflowPublishPath(name, version, "begin"), strings.NewReader("{}"))
	if err != nil {
		return nil, fmt.Errorf("publish failed at begin: %w", err)
	}
	var begin workflowPublishBeginResponse
	if err := decodeWorkflowPublishStep("begin", resp, &begin); err != nil {
		return nil, err
	}
	if len(begin.Assertion) == 0 || bytes.Equal(bytes.TrimSpace(begin.Assertion), []byte("null")) {
		return nil, errors.New("publish failed at begin: the controller's challenge is missing")
	}
	return &begin, nil
}

// workflowPublishFinish submits the signed assertion and decodes the publication.
func workflowPublishFinish(ctx context.Context, client *APIClient, name, version string, assertion []byte) (*workflowPublishResult, error) {
	resp, err := client.doRequest(ctx, http.MethodPost, workflowPublishPath(name, version, "finish"), bytes.NewReader(assertion))
	if err != nil {
		return nil, fmt.Errorf("publish failed at finish: %w", err)
	}
	var result workflowPublishResult
	if err := decodeWorkflowPublishStep("finish", resp, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// decodeWorkflowPublishStep closes resp and decodes the data of a 200 API envelope
// into out; any other status becomes an error carrying the server's code.
func decodeWorkflowPublishStep(step string, resp *http.Response, out any) error {
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxWorkflowPublishResponseBytes))
	if err != nil {
		return fmt.Errorf("publish failed at %s: could not read the controller's response", step)
	}
	if resp.StatusCode != http.StatusOK {
		return workflowPublishStepError(step, resp.StatusCode, body)
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil || len(env.Data) == 0 {
		return fmt.Errorf("publish failed at %s: the controller's response is malformed", step)
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("publish failed at %s: the controller's response is malformed", step)
	}
	return nil
}

// workflowPublishStepError describes a refused step with the controller's error code
// and message (ErrorResponse: {"error":{"code","message"}}), sanitized and bounded.
func workflowPublishStepError(step string, status int, body []byte) error {
	var parsed struct {
		Error json.RawMessage `json:"error"`
	}
	code, message := "", ""
	if json.Unmarshal(body, &parsed) == nil && len(parsed.Error) > 0 {
		var apiErr struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(parsed.Error, &apiErr) == nil {
			code, message = apiErr.Code, apiErr.Message
		} else {
			_ = json.Unmarshal(parsed.Error, &message)
		}
	}
	prefix := fmt.Sprintf("publish refused at %s (status %d)", step, status)
	switch {
	case code != "" && message != "":
		return fmt.Errorf("%s: %s: %s", prefix, logging.SanitizeLogValue(code), logging.SanitizeLogValue(message))
	case code != "":
		return fmt.Errorf("%s: %s", prefix, logging.SanitizeLogValue(code))
	case message != "":
		return fmt.Errorf("%s: %s", prefix, logging.SanitizeLogValue(message))
	}
	return errors.New(prefix)
}

// writeWorkflowPublishResult prints the publication as text or, with asJSON, as JSON.
func writeWorkflowPublishResult(w io.Writer, result *workflowPublishResult, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			return fmt.Errorf("failed to write output: %w", err)
		}
		return nil
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Workflow published\n  Name:         %s\n  Version:      %s\n  Content hash: %s\n  Signer:       %s\n  Signed at:    %s\n",
		escapeControl(result.Name), escapeControl(result.Version), escapeControl(result.ContentHash),
		escapeControl(result.SignerAccountID), result.SignedAt.UTC().Format(time.RFC3339))
	writeCallsLines(&out, result.WorkflowBindings)
	if _, err := io.WriteString(w, out.String()); err != nil {
		return fmt.Errorf("failed to write output: %w", err)
	}
	return nil
}

// writeCallsLines appends one "Calls: <name> <version>" line per called workflow version.
func writeCallsLines(out *strings.Builder, bindings []wfpkg.WorkflowBinding) {
	for _, b := range bindings {
		fmt.Fprintf(out, "  Calls:        %s %s\n", escapeControl(b.Name), escapeControl(b.Version))
	}
}
