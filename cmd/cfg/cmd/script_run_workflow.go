// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// Run now of a library script is one act (Epic #6900): GET
// /api/v1/scripts/{id}/versions/{version}/run-workflow reads whether the script version
// is published (a person published or approved it with a tap), and POST
// /api/v1/workflows/{id}/execute with the exact version and the run inputs runs the
// one-step workflow the controller derives from the script version. Nothing is saved or
// published at run time. The execution names the run (variables.run_id); the run is then
// read and cancelled on /api/v1/runs/{run_id} like any other run.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/controller/fleet/selector"
	wfpkg "github.com/cfgis/cfgms/features/workflow"
)

// States of a script version's run now, as the run-workflow route answers them.
const (
	runWorkflowStatePublished   = "published"
	runWorkflowStateUnpublished = "unpublished"
)

// scriptRunWorkflowState is the data of GET
// /api/v1/scripts/{id}/versions/{version}/run-workflow.
type scriptRunWorkflowState struct {
	State           string `json:"state"`
	WorkflowID      string `json:"workflow_id"`
	WorkflowVersion string `json:"workflow_version"`
	ContentHash     string `json:"content_hash"`
	// RunTenant is the ID of the tenant the run acts in, the only tenant whose stewards
	// it selects; empty from a controller that does not send it.
	RunTenant string `json:"run_tenant"`
}

var (
	// runIDPollInterval is the delay between reads of a run workflow's execution
	// while cfg waits for the run it starts. Overridable in tests.
	runIDPollInterval = time.Second
	// runIDWaitTimeout bounds that wait. The step starts the run as soon as the
	// execution starts, so the bound is reached only when the controller stalls.
	runIDWaitTimeout = time.Minute
)

// scriptRunWorkflowPath is the run-workflow route of one script version, naming the
// tenant and the origin library only when set.
func scriptRunWorkflowPath(id, version, tenant, origin string) string {
	return scriptVersionPath(id, version, "/run-workflow") + runScriptQuery(tenant, origin)
}

// runScriptQuery is the query string of --tenant and --origin ("" when neither is set).
func runScriptQuery(tenant, origin string) string {
	q := url.Values{}
	if tenant != "" {
		q.Set("tenant", tenant)
	}
	if origin != "" {
		q.Set("origin", origin)
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

// scriptRunCall is automationCall whose 409 WORKFLOW_NAME_AMBIGUOUS answer names the
// holders and the --origin flag that picks one.
func scriptRunCall(client *APIClient, method, path, scriptID string) (json.RawMessage, error) {
	return envelopeCall(client, method, path, nil, func(resp *http.Response) error {
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxWorkflowResponseBytes))
		if err != nil {
			return fmt.Errorf("API error (status %d)", resp.StatusCode)
		}
		if e := parseWorkflowAPIError(resp.StatusCode, body); resp.StatusCode == http.StatusConflict &&
			e.code == "WORKFLOW_NAME_AMBIGUOUS" && len(e.holders) > 0 {
			return scriptRunAmbiguousError(scriptID, e.holders)
		}
		return withProofRefusal(resp, body, apiErrorText(resp, body))
	})
}

// scriptRunAmbiguousError names the libraries that hold the script and the flag that
// picks one. Nothing was run.
func scriptRunAmbiguousError(scriptID string, holders []string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "script %s is held by more than one library of the tenant's chain and nothing was run.\nHolders: ", escapeControl(scriptID))
	for i, h := range holders {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(escapeControl(h))
	}
	b.WriteString("\nName the library meant with --origin <tenant> and run it again, with one of:")
	for _, h := range holders {
		fmt.Fprintf(&b, "\n  --origin %s", escapeControl(h))
	}
	return errors.New(b.String())
}

// callScriptRunWorkflow reads the run-now state of script version id@version and
// refuses an answer that names another workflow or version.
func callScriptRunWorkflow(client *APIClient, id, version, tenant, origin string) (*scriptRunWorkflowState, error) {
	data, err := scriptRunCall(client, http.MethodGet, scriptRunWorkflowPath(id, version, tenant, origin), id)
	if err != nil {
		return nil, fmt.Errorf("failed to read the run state of script %s version %s: %w", escapeControl(id), escapeControl(version), err)
	}
	var st scriptRunWorkflowState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("failed to decode the run state: %w", err)
	}
	if st.WorkflowID != wfpkg.ScriptRunWorkflowName(id) || st.WorkflowVersion != version {
		return nil, fmt.Errorf("the controller answered for workflow %s %s, not %s %s; nothing was done",
			escapeControl(st.WorkflowID), escapeControl(st.WorkflowVersion), wfpkg.ScriptRunWorkflowName(id), version)
	}
	return &st, nil
}

// runWorkflowNotRunnable explains a state other than published and names what to do.
// Nothing was run.
func runWorkflowNotRunnable(st *scriptRunWorkflowState, id, version, tenant string) error {
	where := "this tenant"
	if tenant != "" {
		where = "tenant " + tenant
	}
	if st.State != runWorkflowStateUnpublished {
		return fmt.Errorf("the run state of script %s version %s is %q; nothing was run", id, version, escapeControl(st.State))
	}
	return fmt.Errorf("script %s version %s has not been published or approved by a person with a tap in %s, so it cannot be run now; nothing was run.\n"+
		"A person who may publish scripts (script:publish) publishes the version into the library of their own tenant with "+
		"'cfg script publish <file> --id %s --version %s --shell <shell> --platform <platform>', "+
		"or a person approves it in the script approvals; then run this command again. "+
		"A publish with an admin certificate that is bound to no account does not count",
		id, version, where, id, version)
}

// runWorkflowInputs is the inputs object of an execute of the one-step workflow: the
// targets selector and one param_<name> per given parameter.
func runWorkflowInputs(targets string, params map[string]string) map[string]string {
	inputs := make(map[string]string, len(params)+1)
	for k, v := range params {
		inputs[wfpkg.ScriptRunParamInputPrefix+k] = v
	}
	inputs[wfpkg.ScriptRunTargetsInput] = targets
	return inputs
}

// workflowTenantQuery is "?tenant=<tenant>" when tenant is set, else "".
func workflowTenantQuery(tenant string) string {
	if tenant == "" {
		return ""
	}
	return "?tenant=" + url.QueryEscape(tenant)
}

// startScriptRunWorkflow executes the published one-step workflow st names at its exact
// version with the run inputs and the person's signature over the run, and returns the
// execution ID. It sends the content hash st read, so the controller refuses
// (CONTENT_HASH_MISMATCH) content other than that.
func startScriptRunWorkflow(ctx context.Context, client *APIClient, st *scriptRunWorkflowState, tenant, origin, targets string, params map[string]string, signature *runSignature) (string, error) {
	if err := validateWorkflowName(st.WorkflowID); err != nil {
		return "", err
	}
	body, err := json.Marshal(map[string]any{"version": st.WorkflowVersion, "content_hash": st.ContentHash,
		"inputs": runWorkflowInputs(targets, params), "run_signature": signature})
	if err != nil {
		return "", fmt.Errorf("failed to encode request: %w", err)
	}
	res, err := workflowClientRequest(ctx, client, http.MethodPost, workflowExecutePath(st.WorkflowID, runScriptQuery(tenant, origin)), body)
	if err != nil {
		return "", err
	}
	if res.status != http.StatusAccepted {
		e := parseWorkflowAPIError(res.status, res.body)
		if e.code == "WORKFLOW_NAME_AMBIGUOUS" && len(e.holders) > 0 {
			return "", scriptRunAmbiguousError(strings.TrimPrefix(st.WorkflowID, wfpkg.ScriptRunWorkflowPrefix), e.holders)
		}
		return "", workflowFailure("run script", e, st.WorkflowID)
	}
	started, err := decodeWorkflowStarted(res.body)
	if err != nil {
		return "", err
	}
	if !workflowExecutionIDRE.MatchString(started.ExecutionID) {
		return "", fmt.Errorf("the controller answered an invalid execution ID %q", escapeControl(started.ExecutionID))
	}
	return started.ExecutionID, nil
}

// runWorkflowExecution is the part of GET /api/v1/workflows/{id}/executions/{exec_id}
// cfg reads while it waits for the run.
type runWorkflowExecution struct {
	Status    string         `json:"status"`
	Error     string         `json:"error"`
	Variables map[string]any `json:"variables"`
}

// awaitScriptRunID reads the execution until its run step names the run
// (variables.run_id), and returns that run ID. An execution that ends without one
// started no run; the wait is bounded by runIDWaitTimeout.
func awaitScriptRunID(ctx context.Context, client *APIClient, workflowID, execID, tenant string) (string, error) {
	path := workflowExecutionPath(workflowID, execID, "", workflowTenantQuery(tenant))
	deadline := time.Now().Add(runIDWaitTimeout)
	for {
		ex, err := readRunWorkflowExecution(ctx, client, path, workflowID, execID)
		if err != nil {
			return "", err
		}
		if runID, done, err := ex.runID(workflowID, execID); done {
			return runID, err
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("execution %s of %s has not started its run after %s; it may still start it (check 'cfg workflow status %s --workflow %s')",
				execID, workflowID, runIDWaitTimeout, execID, workflowID)
		}
		select {
		case <-time.After(runIDPollInterval):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}

// readRunWorkflowExecution reads one execution of the run workflow.
func readRunWorkflowExecution(ctx context.Context, client *APIClient, path, workflowID, execID string) (*runWorkflowExecution, error) {
	res, err := workflowClientRequest(ctx, client, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if res.status == http.StatusForbidden {
		return nil, &executionReadRefusedError{executionID: execID}
	}
	if err := workflowExpectExecution(res, http.StatusOK, "read the run's execution", execID, workflowID); err != nil {
		return nil, err
	}
	var ex runWorkflowExecution
	if err := json.Unmarshal(res.body, &ex); err != nil {
		return nil, fmt.Errorf("failed to parse execution %s", execID)
	}
	return &ex, nil
}

// runID is the run the execution names (done), an error when it ended without one
// (done), or not done yet.
func (ex *runWorkflowExecution) runID(workflowID, execID string) (string, bool, error) {
	if runID, _ := ex.Variables["run_id"].(string); runID != "" {
		return runID, true, nil
	}
	if !isRunTerminal(ex.Status) {
		return "", false, nil
	}
	detail := ""
	if ex.Error != "" {
		detail = ": " + escapeControl(ex.Error)
	}
	return "", true, fmt.Errorf("execution %s of %s ended %s without starting a run%s", execID, workflowID, escapeControl(ex.Status), detail)
}

// checkRunScriptTargets refuses, before any request, a run with no --target or a
// --target that names a tenant: the targets select devices inside the run tenant only,
// which --tenant names.
func checkRunScriptTargets(target string) error {
	if strings.TrimSpace(target) == "" {
		return errors.New("--target is required: name the devices to run on (a selector inside the run tenant)")
	}
	if _, tenantPath, err := selector.Parse(target); err == nil && tenantPath != "" {
		return fmt.Errorf("--target %q names a tenant: give the tenant with --tenant and a selector inside it with --target", target)
	}
	return nil
}

// runScriptResolveSelector is the selector the confirm gate resolves: the target
// inside the run tenant when --tenant is set.
func runScriptResolveSelector(target, tenant string) string {
	if tenant == "" {
		return target
	}
	return tenant + "/" + target
}

// executionReadRefusedError is the 403 of reading the execution a run now started. The run
// started (the execute was accepted); the caller may not read the execution to learn its run
// id, which takes workflow:read.
type executionReadRefusedError struct{ executionID string }

func (e *executionReadRefusedError) Error() string {
	return fmt.Sprintf("the run started as execution %s, but reading the execution to learn its run ID is refused: following it needs workflow:read", escapeControl(e.executionID))
}

// runStartedUnfollowable reports whether err says the run started but its execution cannot
// be read, and the execution it names.
func runStartedUnfollowable(err error) (execID string, ok bool) {
	var refused *executionReadRefusedError
	if errors.As(err, &refused) {
		return refused.executionID, true
	}
	return "", false
}

// resolveRunScriptTargets resolves --target inside the run tenant for the multi-host confirm.
// runTenant is the run tenant the controller named on the run-workflow read. A principal that
// may run but not list stewards (workflow:execute without steward:list) gets a 403: with --yes
// the run goes ahead without the local preview and the matches are nil; without --yes nothing
// runs, because there is no count to confirm.
func resolveRunScriptTargets(client *APIClient, runTenant string) ([]StewardInfo, error) {
	resolved := runScriptResolveSelector(stewardRunTarget, stewardRunTenant)
	matches, err := resolveActionTargets(context.Background(), client, resolved)
	var refused *apiStatusError
	if errors.As(err, &refused) && refused.Status == http.StatusForbidden {
		if !stewardYes {
			return nil, errors.New("the stewards --target matches cannot be listed with your permissions (steward:list), so there is no count to confirm; nothing was run.\n" +
				"Pass --yes to run without the preview")
		}
		fmt.Fprintln(os.Stderr, "the matched stewards could not be listed (steward:list is not granted); running without the local preview")
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if matches, err = runTenantMatches(matches, stewardRunTarget, resolved, previewTenant(runTenant, stewardRunTenant)); err != nil {
		return nil, err
	}
	if err := confirmMultiHost(matches, stewardYes); err != nil {
		return nil, err
	}
	return matches, nil
}

// previewTenant is the tenant whose matches the preview keeps: the run tenant the
// controller named, else (a controller that does not name it) the --tenant flag as
// given, else none, so nothing is filtered.
func previewTenant(runTenant, flagTenant string) string {
	if runTenant != "" {
		return runTenant
	}
	return flagTenant
}

// runTenantMatches keeps the matches of runTenant, the only tenant whose devices the run
// selects; an empty runTenant keeps every match. The resolved selector also matches
// stewards of other tenants: their count is printed on stderr with the --tenant hint
// (printLeftOut). A selector the run tenant's controller refuses is refused here first
// (checkRunTenantMatches).
func runTenantMatches(matches []StewardInfo, target, resolved, runTenant string) ([]StewardInfo, error) {
	if runTenant == "" {
		return matches, nil
	}
	kept := slices.DeleteFunc(slices.Clone(matches), func(m StewardInfo) bool { return m.TenantID != runTenant })
	if err := checkRunTenantMatches(matches, len(kept), target, resolved, runTenant); err != nil {
		return nil, err
	}
	printLeftOut(len(matches)-len(kept), runTenant)
	return kept, nil
}

// checkRunTenantMatches refuses, before anything runs, the run the controller would
// refuse: a --target (target) that names by id a matched device of another tenant than
// runTenant (the controller refuses a run that names a device outside its run tenant),
// and a resolved selector none of whose matches is a steward of runTenant (kept is how
// many are), each with the --tenant hint.
func checkRunTenantMatches(matches []StewardInfo, kept int, target, resolved, runTenant string) error {
	if named := namedOtherTenantDevices(matches, target, runTenant); named > 0 {
		return namedOtherTenantError(named, runTenant)
	}
	if kept == 0 {
		return fmt.Errorf("%w of tenant %s; nothing was run.\n%s",
			noStewardsMatchedError(resolved), escapeControl(runTenant), leftOutHint(len(matches), runTenant))
	}
	return nil
}

// namedOtherTenantDevices is how many of the matches target names by id (an id: term or
// a bare steward ID, as the controller parses it) that are not devices of runTenant.
func namedOtherTenantDevices(matches []StewardInfo, target, runTenant string) int {
	filter, _, err := selector.Parse(target)
	if err != nil {
		return 0
	}
	named := 0
	for _, m := range matches {
		if m.TenantID != runTenant && slices.Contains(filter.IDs, m.ID) {
			named++
		}
	}
	return named
}

// namedOtherTenantError is the refusal of a --target that names by id named devices of
// other tenants than runTenant.
func namedOtherTenantError(named int, runTenant string) error {
	what, them := fmt.Sprintf("%d devices of other tenants", named), "those devices"
	if named == 1 {
		what, them = "1 device of another tenant", "that device"
	}
	return fmt.Errorf("--target names %s by id, outside the run tenant %s; nothing was run.\n"+
		"To run the script there, use --tenant <tenant>; to run it in %s, leave %s out of --target",
		what, escapeControl(runTenant), escapeControl(runTenant), them)
}

// printLeftOut prints leftOutHint on stderr when the run leaves out a matched steward.
func printLeftOut(leftOut int, runTenant string) {
	if leftOut > 0 {
		fmt.Fprintln(os.Stderr, leftOutHint(leftOut, runTenant))
	}
}

// leftOutHint says how many matched stewards of other tenants the run leaves out and how
// to run the script on them.
func leftOutHint(leftOut int, runTenant string) string {
	what := fmt.Sprintf("%d matched stewards of other tenants are", leftOut)
	if leftOut == 1 {
		what = "1 matched steward of another tenant is"
	}
	return fmt.Sprintf("%s left out: this run reaches only the stewards of tenant %s. "+
		"To run the script on them, run it in their tenant with --tenant <tenant>.", what, escapeControl(runTenant))
}

// emitRunScriptJSON writes the --json output of run-script: the keyed array of
// emitKeyedDispatchOutput, one entry per matched steward, each with the run and execution IDs.
// When the matched stewards could not be listed (matches nil: steward:list refused, --yes
// given) the array has the same shape with one entry keyed by the --target selector as given,
// so every caller parses one top-level shape.
func emitRunScriptJSON(matches []StewardInfo, target, runID, execID string) error {
	payload := map[string]interface{}{"run_id": runID, "execution_id": execID}
	if matches != nil {
		return emitKeyedDispatchOutput(matches, payload)
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode([]KeyedOutputEntry{{Key: target, Success: true, Payload: payloadJSON}})
}
