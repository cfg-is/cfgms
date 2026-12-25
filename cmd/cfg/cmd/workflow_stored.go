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
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"
)

const (
	// maxWorkflowResponseBytes caps how much of any workflow response body is read.
	maxWorkflowResponseBytes = 16 << 20
	// workflowsPath is the controller's workflow collection route.
	workflowsPath = "/api/v1/workflows"
)

var (
	// workflowTarget* are the --tenant and --origin flags of the verbs that act on a stored workflow.
	workflowTargetTenant string
	workflowTargetOrigin string
	// workflowExecuteInputs are the repeated --input flags of cfg workflow execute.
	workflowExecuteInputs []string
	// workflowShareVersion is the --version flag of cfg workflow share.
	workflowShareVersion string
)

// workflowExecuteCmd runs a stored workflow by name.
var workflowExecuteCmd = &cobra.Command{
	Use:   "execute <name>",
	Short: "Run a stored workflow by name",
	Long: `Run a workflow that is already stored on the controller and print the execution it started: the
execution id, the tenant it runs in, the version, and the owner tenant when the version belongs to
another tenant. ('cfg workflow run <file.yaml>' submits a file and runs it; this verb runs a stored one.)

--tenant runs it in a client tenant below yours: the execution runs, is stored and is read there, with
your own permissions. Without it the workflow runs in your own tenant. A root-scoped caller needs an
active tenant crossing for a client tenant.

A name held by more than one tenant (your own and a tenant that shares it with you, or several holders
seen from a target tenant) is refused and nothing starts. The error lists the holders; run it again with
--origin <tenant> to name the one you mean. A workflow a parent tenant shares runs at exactly the version
it shares, in your tenant.

--input key=value gives a value to a declared input and may be repeated; a key given twice is refused.
A value that is exactly true or false is sent as a boolean, a value in double quotes ("true" or
"hello world") is sent as the quoted text, and everything else is sent as the text typed, so 42 and null
reach the workflow as the strings "42" and "null". The controller checks the values against the declared
inputs and names each one it refuses.

The controller asks a person for a presence tap to run a workflow, and cfg answers the challenge through
its normal step-up path (an API key needs none).

Examples:
  # Run in your own tenant
  cfg workflow execute nightly-report --input region=east --input dry_run=true

  # Run in a client tenant
  cfg workflow execute nightly-report --tenant client-1

  # Run the workflow a parent tenant shares, when you also hold one of that name
  cfg workflow execute patch-linux-fleet --tenant client-1 --origin msp-a`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowExecute,
}

// workflowShareVersionRE is the only version form share accepts: MAJOR.MINOR.PATCH in plain digits.
var workflowShareVersionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// workflowShareCmd shares one published version of the caller's own workflow with its descendants.
var workflowShareCmd = &cobra.Command{
	Use:   "share <name> --version <x.y.z>",
	Short: "Share one published version of a workflow with the tenants below yours",
	Long: `Make one published version of a workflow of your own tenant available to every tenant below it. A
descendant then sees and runs exactly that version in its own tenant; it cannot change the workflow, its
versions or the share. Sharing again moves the pin to another version.

The version must be stored in your tenant, published ('cfg workflow publish') and still verify there. A
version that calls other workflows must bind them in its publication (a run calls each workflow at the
version its publication binds, from your tenant), and the root tenant cannot share. The controller asks
for a presence tap for this action, and cfg answers the challenge through its normal step-up path. An API
key cannot share.

Example:
  cfg workflow share patch-linux-fleet --version 1.2.0 --authenticator agent-1`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowShare,
}

// workflowUnshareCmd withdraws a share.
var workflowUnshareCmd = &cobra.Command{
	Use:   "unshare <name>",
	Short: "Withdraw the share of a workflow",
	Long: `Withdraw the share of a workflow of your own tenant. A descendant can no longer see or start it; a run
already started continues. The stored versions are not touched. Withdrawing takes no presence tap.

Example:
  cfg workflow unshare patch-linux-fleet`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowUnshare,
}

func init() {
	for _, c := range []*cobra.Command{workflowExecuteCmd, workflowShareCmd, workflowUnshareCmd} {
		addWorkflowTriggerConnectionFlags(c)
	}
	addWorkflowTargetFlags(workflowExecuteCmd)
	workflowExecuteCmd.Flags().StringArrayVar(&workflowExecuteInputs, "input", nil, "Value for a declared input as key=value (repeatable)")
	workflowShareCmd.Flags().StringVar(&workflowShareVersion, "version", "", "Published version to share, MAJOR.MINOR.PATCH (required)")
	_ = workflowShareCmd.MarkFlagRequired("version")
	workflowCmd.AddCommand(workflowExecuteCmd, workflowShareCmd, workflowUnshareCmd)
}

// addWorkflowTargetFlags registers --tenant and --origin on a verb that acts on a stored workflow.
func addWorkflowTargetFlags(c *cobra.Command) {
	c.Flags().StringVar(&workflowTargetTenant, "tenant", "", "Act in this tenant below yours (a client tenant)")
	c.Flags().StringVar(&workflowTargetOrigin, "origin", "", "Tenant whose workflow is meant, when the name is held by several tenants")
}

// validateWorkflowName applies the workflow name rule plus ".", "..", which url.PathEscape leaves alone
// and which would address a parent route.
func validateWorkflowName(name string) error {
	if !workflowNameRE.MatchString(name) || name == "." || name == ".." {
		return fmt.Errorf("workflow name %q invalid: must match %s and must not be '.' or '..'", name, workflowNameRE.String())
	}
	return nil
}

// workflowTargetQuery is the query string of the --tenant and --origin flags that were given ("" when
// none), with each value URL-escaped. A flag given empty is refused: the API answers it as an unknown tenant.
func workflowTargetQuery(cmd *cobra.Command) (string, error) {
	q := url.Values{}
	for _, f := range []struct{ name, value string }{{"tenant", workflowTargetTenant}, {"origin", workflowTargetOrigin}} {
		if fl := cmd.Flags().Lookup(f.name); fl == nil || (!fl.Changed && f.value == "") {
			continue
		}
		if f.value == "" {
			return "", fmt.Errorf("--%s must not be empty", f.name)
		}
		q.Set(f.name, f.value)
	}
	if len(q) == 0 {
		return "", nil
	}
	return "?" + q.Encode(), nil
}

// workflowCtx returns the command's context, or a background one when it has none.
func workflowCtx(cmd *cobra.Command) context.Context {
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}

// workflowResult is one controller answer: the status and the body, read up to the cap.
type workflowResult struct {
	status int
	body   []byte
}

// errWorkflowResponseRead marks an error that happened after the controller began to answer: reading
// or bounding the response body failed, so the outcome of the request is not known.
var errWorkflowResponseRead = errors.New("response not read")

// workflowRequest sends one request through the session or bundle client and reads the whole answer.
func workflowRequest(ctx context.Context, method, path string, body []byte) (*workflowResult, error) {
	return workflowRequestTimeout(ctx, method, path, body, 0)
}

// workflowRequestTimeout is workflowRequest with the HTTP client's overall timeout replaced by timeout
// when it is positive. The client is the one this call obtained, so no other request is affected.
func workflowRequestTimeout(ctx context.Context, method, path string, body []byte, timeout time.Duration) (*workflowResult, error) {
	client, err := getWorkflowClient()
	if err != nil {
		return nil, fmt.Errorf("failed to create API client: %w", err)
	}
	if timeout > 0 {
		client.httpClient.Timeout = timeout
	}
	return workflowClientRequest(ctx, client, method, path, body)
}

// workflowClientRequest is workflowRequest through a client the caller already holds.
func workflowClientRequest(ctx context.Context, client *APIClient, method, path string, body []byte) (*workflowResult, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	resp, err := client.doRequest(ctx, method, path, rdr)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxWorkflowResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w: %w", errWorkflowResponseRead, err)
	}
	if len(data) > maxWorkflowResponseBytes {
		return nil, fmt.Errorf("controller response is larger than %d bytes: %w", maxWorkflowResponseBytes, errWorkflowResponseRead)
	}
	return &workflowResult{status: resp.StatusCode, body: data}, nil
}

// workflowAPIError is what a refused workflow request carries. The workflow routes answer
// {"error":"text","code":"X"}; the tenant checks answer {"error":{"code":"X","message":"text"}}.
type workflowAPIError struct {
	status  int
	code    string
	message string
	holders []string
	fields  []workflowFieldError
	// publication is the refusal's publication state: the "publication" field, or
	// error.details.publication of the central error shape.
	publication *publicationStateView
}

// publicationStateView is a publication state the controller answers: whether the
// version's publication verifies now, its bound versions included, and if not why, the
// called workflow the reason is about and the workflows to publish first, bottom up.
type publicationStateView struct {
	Verifies     bool                `json:"verifies"`
	Reason       string              `json:"reason"`
	Called       *calledVersionView  `json:"called"`
	PublishFirst []calledVersionView `json:"publish_first"`
	Message      string              `json:"message"`
}

// calledVersionView is a called workflow and, when one is bound, its bound version.
type calledVersionView struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// fixedPublicationNotes are the notes of the reasons that name no workflow to publish.
var fixedPublicationNotes = map[string]string{
	"unavailable":            "publication could not be checked now",
	"pinned_content_changed": "set the version again (pinned_content_changed)",
	"calls_over_limit":       "change the calls (calls_over_limit)",
}

// publicationNote is the short note of a publication state that does not verify, for the
// NOTE and ATTENTION columns; "" for no state or one that verifies. It says what to do:
// for the reasons that name workflows, the workflows to publish first, joined with
// ", then " in the order given (bottom up) and with ", " for calls_not_bound and
// not_published, whose workflows come in no particular order, followed by the reason
// code. unavailable and a plain not published carry no code. Every controller string
// passes through escapeControl.
func publicationNote(p *publicationStateView) string {
	if p == nil || p.Verifies {
		return ""
	}
	if note, ok := fixedPublicationNotes[p.Reason]; ok {
		return note
	}
	first := publishFirstNames(p.PublishFirst)
	reason := escapeControl(p.Reason)
	sep, verb := ", then ", "publish again"
	if p.Reason == "not_published" || p.Reason == "calls_not_bound" {
		sep = ", "
	}
	if p.Reason == "not_published" {
		verb = "publish"
	}
	switch {
	case len(first) == 0 && p.Reason == "not_published":
		return "not published"
	case len(first) == 0:
		return verb + " (" + reason + ")"
	}
	return verb + " after: " + strings.Join(first, sep) + " (" + reason + ")"
}

// publishFirstNames is each called workflow to publish first, "name version" when it
// names a bound version, control characters escaped.
func publishFirstNames(calls []calledVersionView) []string {
	first := make([]string, 0, len(calls))
	for _, c := range calls {
		name := escapeControl(c.Name)
		if c.Version != "" {
			name += " " + escapeControl(c.Version)
		}
		first = append(first, name)
	}
	return first
}

// publicationMessage is the controller's sentence of a publication state that does not
// verify, control characters escaped, or "".
func publicationMessage(p *publicationStateView) string {
	if p == nil || p.Verifies {
		return ""
	}
	return escapeControl(truncateRunes(p.Message, maxWorkflowErrorText))
}

// workflowFieldError is one input the engine refused.
type workflowFieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// parseWorkflowAPIError reads status and body into the code, message, holders and refused inputs.
// A body that is not JSON yields a message of its own text.
func parseWorkflowAPIError(status int, body []byte) workflowAPIError {
	e := workflowAPIError{status: status}
	var raw struct {
		Error       json.RawMessage       `json:"error"`
		Code        string                `json:"code"`
		Holders     []string              `json:"holders"`
		Fields      []workflowFieldError  `json:"fields"`
		Publication *publicationStateView `json:"publication"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		e.message = truncateRunes(strings.TrimSpace(string(body)), maxWorkflowErrorText)
		return e
	}
	e.code, e.holders, e.fields, e.publication = truncateRunes(raw.Code, maxWorkflowErrorText), raw.Holders, raw.Fields, raw.Publication
	var nested struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Details struct {
			Publication *publicationStateView `json:"publication"`
		} `json:"details"`
	}
	if json.Unmarshal(raw.Error, &nested) == nil && (nested.Code != "" || nested.Message != "") {
		e.code, e.message = truncateRunes(nested.Code, maxWorkflowErrorText), truncateRunes(nested.Message, maxWorkflowErrorText)
		e.publication = nested.Details.Publication
		return e
	}
	_ = json.Unmarshal(raw.Error, &e.message)
	e.message = truncateRunes(e.message, maxWorkflowErrorText)
	return e
}

// maxWorkflowErrorText bounds the controller text an error carries, in bytes.
const maxWorkflowErrorText = 512

// truncateRunes cuts s to at most max bytes without splitting a UTF-8 sequence.
func truncateRunes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// workflowCodeSentences gives each refusal a controller code can carry one clear sentence.
var workflowCodeSentences = map[string]string{
	"RUN_SIGNATURE_REQUIRED":            "a person's run now of a library script must be signed and this request carried no signature, so nothing started; run it with 'cfg steward run-script', which signs it",
	"RUN_SIGNATURE_NOT_ALLOWED":         "only a person's own run now of a library script may be signed (not an API key or other machine credential), so nothing started",
	"INVALID_RUN_SIGNATURE":             "the controller could not read the run signature, so nothing started; check that cfg and the controller are the same version",
	"RUN_SIGNATURE_EXPIRED":             "the run signature expired or is valid for too long, so nothing started; check this computer's clock and run the command again",
	"RUN_SIGNATURE_NOT_VERIFIED":        "the signature is not yours over this run (the credential is not your account's, or the script, parameters or targets changed), so nothing started",
	"RUN_SIGNATURE_NONCE_USED":          "the run signature was already used, so nothing started; run the command again to sign a new one",
	"SHARED_VERSION_NOT_VERIFIED":       "the shared version is no longer published by its owner tenant, so nothing started; ask the owner to publish it again and share it again",
	"WORKFLOW_NOT_SHAREABLE":            "this version calls other workflows its publication does not bind, so it cannot be shared or run through a share; publish it again with 'cfg workflow publish <name> <version>' to bind the workflows it calls",
	"WORKFLOW_SHARE_UNAVAILABLE":        "the root tenant cannot share workflows: it is not a sharing ancestor, so nothing it shares would reach any tenant",
	"WORKFLOW_VERSION_NOT_PUBLISHED":    "only a published version can be shared; publish it first with 'cfg workflow publish <name> <version>'",
	"WORKFLOW_PUBLICATION_NOT_VERIFIED": "the version's publication no longer verifies, or a workflow it calls is no longer published at the version its publication binds, or the workflows it calls nest deeper than 8, call each other in a cycle or bind more than 64 versions in all, so it was not shared or started; publish it again with 'cfg workflow publish <name> <version>'",
	"WORKFLOW_VERSION_NOT_FOUND":        "your tenant stores no such version of the workflow",
	"START_REFUSED":                     "the controller refused to start the workflow; nothing ran",
	"START_NOT_PERMITTED":               "you may not start this workflow in this tenant (it needs workflow:execute there); nothing ran",
	"START_CHECK_UNAVAILABLE":           "the controller could not check whether the workflow may start; nothing ran; try again shortly",
	"APPROVAL_PENDING":                  "a run under an automation grant may start only a version approved for automation, and this version awaits an approval; nothing ran",
	"CONTENT_NOT_APPROVED":              "a run under an automation grant may start only a version approved for automation, and this version is not; nothing ran",
	"WORKFLOW_CALLS_OTHER_WORKFLOWS":    "a run calls each workflow at the version its publication binds, and this version calls other workflows its publication does not bind; nothing ran; publish it again with 'cfg workflow publish <name> <version>' to bind the workflows it calls",
	"OUTSIDE_GRANT_REACH":               "the run that asked acts under an automation grant, and the run tenant is unavailable or outside that grant's reach; nothing ran",
	"RUN_ORIGIN_ENDED":                  "the run that asked acts under a trigger or automation grant that was revoked, ended or set up again; nothing ran",
	"FANOUT_UNAVAILABLE":                "a caller of the root tenant cannot fan out; run the workflow in one tenant at a time with 'cfg workflow execute --tenant'",
	"INVALID_FANOUT_TARGETS":            "the fan-out needs between 1 and 200 target tenants: name them with --tenants, or use --all-clients in a tenant that has client tenants",
}

// workflowCodeSentence is the sentence of e's code. A grant refusal that names why (the
// missing automation opt-in) is not one an approval resolves, so it reads as "not
// approved" followed by the reason.
func workflowCodeSentence(e workflowAPIError) (string, bool) {
	sentence, ok := workflowCodeSentences[e.code]
	if e.code != "APPROVAL_PENDING" && e.code != "CONTENT_NOT_APPROVED" {
		return sentence, ok
	}
	if _, reason, named := strings.Cut(e.message, ": "); named && reason != "" {
		return workflowCodeSentences["CONTENT_NOT_APPROVED"] + ": " + escapeControl(reason), true
	}
	return sentence, ok
}

// workflowFailure turns a refused request into the error cfg prints. action is the verb's
// description ("run workflow", "share workflow"); every controller-supplied string passes
// through escapeControl.
func workflowFailure(action string, e workflowAPIError, name string) error {
	switch {
	case e.code == "WORKFLOW_NAME_AMBIGUOUS" && len(e.holders) > 0:
		return workflowAmbiguousError(name, e.holders)
	case e.code == "TENANT_NOT_FOUND":
		return fmt.Errorf("%s: tenant not found: it does not exist or is not inside your tenant subtree", action)
	case len(e.fields) > 0:
		return fmt.Errorf("%s: invalid workflow inputs: %s", action, workflowFieldText(e.fields))
	}
	if why := publicationRefusal(e); why != "" {
		// The controller said why the version does not verify and what to publish first.
		return fmt.Errorf("%s: nothing ran: %s (%s)", action, why, e.code)
	}
	if sentence, ok := workflowCodeSentence(e); ok {
		return fmt.Errorf("%s: %s (%s)", action, sentence, e.code)
	}
	detail := escapeControl(e.message)
	if detail == "" {
		detail = escapeControl(e.code)
	}
	if detail == "" {
		return fmt.Errorf("%s: controller returned status %d", action, e.status)
	}
	return fmt.Errorf("%s: controller returned status %d: %s", action, e.status, detail)
}

// publicationRefusal is the controller's sentence of why a refused version does not verify
// and what to publish first, for the two refusals that carry one, else "".
func publicationRefusal(e workflowAPIError) string {
	if e.code != "WORKFLOW_PUBLICATION_NOT_VERIFIED" && e.code != "WORKFLOW_CALLS_OTHER_WORKFLOWS" {
		return ""
	}
	return publicationMessage(e.publication)
}

// workflowAmbiguousError names the holders and the exact flag that picks one.
func workflowAmbiguousError(name string, holders []string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "workflow %q is held by more than one tenant and nothing started.\nHolders: ", name)
	for i, h := range holders {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(escapeControl(h))
	}
	b.WriteString("\nName the one you mean and run it again, with one of:")
	for _, h := range holders {
		fmt.Fprintf(&b, "\n  --origin %s", escapeControl(h))
	}
	return fmt.Errorf("%s", b.String())
}

// workflowFieldText joins the refused inputs as "field: message".
func workflowFieldText(fields []workflowFieldError) string {
	parts := make([]string, len(fields))
	for i, f := range fields {
		parts[i] = escapeControl(f.Field) + ": " + escapeControl(f.Message)
	}
	return strings.Join(parts, "; ")
}

// workflowExpect returns nil for a response with the wanted status and the refusal error for any other.
func workflowExpect(res *workflowResult, want int, action, name string) error {
	if res.status == want {
		return nil
	}
	return workflowFailure(action, parseWorkflowAPIError(res.status, res.body), name)
}

// workflowCell makes a controller-supplied string safe to print, with "-" for an empty one.
func workflowCell(s string) string {
	if s == "" {
		return "-"
	}
	return escapeControl(s)
}

// workflowRows prints rows as an aligned table.
func workflowRows(cmd *cobra.Command, rows [][]string) error {
	return writeTriggerRows(cmd.OutOrStdout(), rows)
}

// parseWorkflowInputs turns the --input flags into the "inputs" object of the execute body. A key
// given twice or without a name is refused. See the verb's help for how a value becomes a boolean or a string.
func parseWorkflowInputs(args []string) (map[string]any, error) {
	inputs := make(map[string]any, len(args))
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid --input %q: expected key=value", a)
		}
		if _, dup := inputs[k]; dup {
			return nil, fmt.Errorf("--input %q given twice", k)
		}
		inputs[k] = workflowInputValue(v)
	}
	return inputs, nil
}

// workflowInputValue is the typed value of one --input: true and false are booleans, a double-quoted
// JSON string is its text, anything else is the text as typed. Declared inputs are strings, enums
// (strings) and booleans, so no other JSON type is ever produced.
func workflowInputValue(v string) any {
	switch v {
	case "true":
		return true
	case "false":
		return false
	}
	if strings.HasPrefix(v, `"`) {
		var s string
		if json.Unmarshal([]byte(v), &s) == nil {
			return s
		}
	}
	return v
}

// workflowRunRecordView is the run record of an execution as the controller returns it.
type workflowRunRecordView struct {
	StartedBy struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	} `json:"started_by"`
	Authority   string `json:"authority"`
	Version     string `json:"version"`
	OwnerTenant string `json:"owner_tenant"`
	Shared      bool   `json:"shared"`
}

// workflowExecuteResponse is the 202 body of the execute route.
type workflowExecuteResponse struct {
	ExecutionID  string                 `json:"execution_id"`
	WorkflowName string                 `json:"workflow_name"`
	Status       string                 `json:"status"`
	TenantID     string                 `json:"tenant_id"`
	RunRecord    *workflowRunRecordView `json:"run_record"`
}

// workflowExecutePath is the execute route of name with the target query.
func workflowExecutePath(name, query string) string {
	return workflowsPath + "/" + url.PathEscape(name) + "/execute" + query
}

func runWorkflowExecute(cmd *cobra.Command, args []string) error {
	name := args[0]
	if err := validateWorkflowName(name); err != nil {
		return err
	}
	query, err := workflowTargetQuery(cmd)
	if err != nil {
		return err
	}
	inputs, err := parseWorkflowInputs(workflowExecuteInputs)
	if err != nil {
		return err
	}
	body := []byte("{}")
	if len(inputs) > 0 {
		if body, err = json.Marshal(map[string]any{"inputs": inputs}); err != nil {
			return fmt.Errorf("failed to encode inputs: %w", err)
		}
	}
	res, err := workflowRequest(workflowCtx(cmd), http.MethodPost, workflowExecutePath(name, query), body)
	if err != nil {
		return err
	}
	if err := workflowExpect(res, http.StatusAccepted, "run workflow", name); err != nil {
		return err
	}
	started, err := decodeWorkflowStarted(res.body)
	if err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, res.body)
	}
	return writeWorkflowStarted(cmd, started)
}

// decodeWorkflowStarted decodes the 202 of an execute and refuses one without an execution id: the
// controller accepted the request, so the workflow may have started.
func decodeWorkflowStarted(body []byte) (workflowExecuteResponse, error) {
	var started workflowExecuteResponse
	if err := json.Unmarshal(body, &started); err != nil || started.ExecutionID == "" {
		return started, fmt.Errorf("the controller accepted the run but its answer carries no execution_id; the workflow may have started (check 'cfg workflow status')")
	}
	return started, nil
}

// writeWorkflowStarted prints the execution a run started.
func writeWorkflowStarted(cmd *cobra.Command, s workflowExecuteResponse) error {
	rows := [][]string{
		{"Execution ID:", workflowCell(s.ExecutionID)},
		{"Workflow:", workflowCell(s.WorkflowName)},
		{"Status:", workflowCell(s.Status)},
		{"Tenant:", workflowCell(s.TenantID)},
	}
	if rec := s.RunRecord; rec != nil {
		rows = append(rows, []string{"Version:", workflowCell(rec.Version)})
		rows = append(rows, workflowRecordTail(rec)...)
	}
	if err := writeTriggerLine(cmd.OutOrStdout(), "Workflow execution started"); err != nil {
		return err
	}
	return workflowRows(cmd, rows)
}

// workflowRecordTail is the owner and shared rows of a run record, present only when they apply.
func workflowRecordTail(rec *workflowRunRecordView) [][]string {
	var rows [][]string
	if rec.OwnerTenant != "" {
		rows = append(rows, []string{"Owner tenant:", workflowCell(rec.OwnerTenant)})
	}
	if rec.Shared {
		rows = append(rows, []string{"Shared:", "yes (runs exactly the version its owner shares)"})
	}
	return rows
}

// workflowListEntryView is one entry of the workflow list, with its origin and share marks.
type workflowListEntryView struct {
	Name          string                   `json:"name"`
	Version       string                   `json:"version"`
	Steps         []map[string]interface{} `json:"steps"`
	OriginTenant  string                   `json:"origin_tenant"`
	Inherited     bool                     `json:"inherited"`
	SharedVersion string                   `json:"shared_version"`
	ReadOnly      bool                     `json:"read_only"`
	Shared        *struct {
		Version string `json:"version"`
	} `json:"shared"`
	PublicationState *publicationStateView `json:"publication_state"`
}

// workflowListNote describes how a list entry is held: inherited from an ancestor, a version an
// ancestor shares (read-only, pinned), or an entry of the tenant's own that it shares; and,
// when its publication does not verify now, what to publish (publicationNote).
func workflowListNote(e workflowListEntryView) string {
	var notes []string
	if e.Inherited {
		notes = append(notes, "inherited")
	}
	if e.SharedVersion != "" {
		notes = append(notes, "shared "+escapeControl(e.SharedVersion))
	}
	if e.ReadOnly {
		notes = append(notes, "read-only")
	}
	if e.Shared != nil {
		notes = append(notes, "shared: "+escapeControl(e.Shared.Version))
	}
	if note := publicationNote(e.PublicationState); note != "" {
		notes = append(notes, note)
	}
	if len(notes) == 0 {
		return "-"
	}
	return strings.Join(notes, ", ")
}

// writeWorkflowList prints the list table: name, version, steps, origin tenant and notes.
func writeWorkflowList(cmd *cobra.Command, entries []workflowListEntryView) error {
	if len(entries) == 0 {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), "No workflows registered.")
		if err != nil {
			return fmt.Errorf("failed to write output: %w", err)
		}
		return nil
	}
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	rows := []string{"NAME\tVERSION\tSTEPS\tORIGIN\tNOTE"}
	for _, e := range entries {
		rows = append(rows, strings.Join([]string{escapeControl(e.Name), escapeControl(e.Version),
			strconv.Itoa(len(e.Steps)), workflowCell(e.OriginTenant), workflowListNote(e)}, "\t"))
	}
	for _, r := range rows {
		if _, err := fmt.Fprintln(w, r); err != nil {
			return fmt.Errorf("failed to write output: %w", err)
		}
	}
	return w.Flush()
}

// runWorkflowShareCall sends the share or unshare request and checks its status.
func runWorkflowShareCall(cmd *cobra.Command, method, action string, name string, body []byte) (*workflowResult, error) {
	path := workflowsPath + "/" + url.PathEscape(name) + "/share"
	res, err := workflowRequest(workflowCtx(cmd), method, path, body)
	if err != nil {
		return nil, err
	}
	if err := workflowExpect(res, http.StatusOK, action, name); err != nil {
		return nil, err
	}
	return res, nil
}

func runWorkflowShare(cmd *cobra.Command, args []string) error {
	name := args[0]
	if err := validateWorkflowName(name); err != nil {
		return err
	}
	if !workflowShareVersionRE.MatchString(workflowShareVersion) {
		return fmt.Errorf("workflow version %q invalid: must be MAJOR.MINOR.PATCH, digits only, no leading zeros, no pre-release or build suffix", workflowShareVersion)
	}
	body, err := json.Marshal(map[string]string{"version": workflowShareVersion})
	if err != nil {
		return fmt.Errorf("failed to encode share request: %w", err)
	}
	res, err := runWorkflowShareCall(cmd, http.MethodPut, "share workflow", name, body)
	if err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, res.body)
	}
	var share struct {
		OwnerTenant string `json:"owner_tenant"`
		Name        string `json:"name"`
		Version     string `json:"version"`
		ContentHash string `json:"content_hash"`
	}
	if err := json.Unmarshal(res.body, &share); err != nil {
		return fmt.Errorf("failed to parse share response")
	}
	if err := writeTriggerLine(cmd.OutOrStdout(), "Workflow shared"); err != nil {
		return err
	}
	rows := [][]string{
		{"Name:", workflowCell(share.Name)}, {"Version:", workflowCell(share.Version)},
		{"Owner tenant:", workflowCell(share.OwnerTenant)}, {"Content hash:", workflowCell(share.ContentHash)},
	}
	if err := workflowRows(cmd, rows); err != nil {
		return err
	}
	return writeTriggerLine(cmd.OutOrStdout(), "Tenants below %s now run exactly version %s of %s in their own tenant.",
		workflowCell(share.OwnerTenant), workflowCell(share.Version), workflowCell(share.Name))
}

func runWorkflowUnshare(cmd *cobra.Command, args []string) error {
	name := args[0]
	if err := validateWorkflowName(name); err != nil {
		return err
	}
	res, err := runWorkflowShareCall(cmd, http.MethodDelete, "unshare workflow", name, nil)
	if err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, res.body)
	}
	var out struct {
		Unshared string `json:"unshared"`
		Version  string `json:"version"`
	}
	if err := json.Unmarshal(res.body, &out); err != nil {
		return fmt.Errorf("failed to parse unshare response")
	}
	return writeTriggerLine(cmd.OutOrStdout(), "Workflow %s is no longer shared (was version %s). Runs already started continue.",
		workflowCell(out.Unshared), workflowCell(out.Version))
}
