// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// Run now of a library script is a trigger of the script version's published one-step
// workflow (Epic #6900): GET /api/v1/scripts/{id}/versions/{version}/run-workflow reads
// its state, POST on that path saves it, the workflow publish ceremony publishes it,
// PUT /api/v1/workflows/{id}/versions/{version}/permissions sets its list, and POST
// /api/v1/workflows/{id}/execute with the exact version and the run inputs runs it.
// The execution names the run (variables.run_id); the run is then read and cancelled
// on /api/v1/runs/{run_id} like any other run. Publish, set-list and run are separate
// acts, each with its own tap.

import (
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

	"github.com/cfgis/cfgms/features/controller/fleet/selector"
	wfpkg "github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/softauthn"
)

// States of a script version's one-step workflow, as the run-workflow route answers them.
const (
	runWorkflowStateMissing   = "missing"
	runWorkflowStateSaved     = "saved"
	runWorkflowStatePublished = "published"
	runWorkflowStateStale     = "stale"
	runWorkflowStateForeign   = "foreign"
)

// scriptRunWorkflowState is the data of GET and POST
// /api/v1/scripts/{id}/versions/{version}/run-workflow.
type scriptRunWorkflowState struct {
	State           string `json:"state"`
	WorkflowID      string `json:"workflow_id"`
	WorkflowVersion string `json:"workflow_version"`
	ContentHash     string `json:"content_hash"`
	MayPublish      bool   `json:"may_publish"`
}

var (
	// runIDPollInterval is the delay between reads of a run workflow's execution
	// while cfg waits for the run it starts. Overridable in tests.
	runIDPollInterval = time.Second
	// runIDWaitTimeout bounds that wait. The step starts the run as soon as the
	// execution starts, so the bound is reached only when the controller stalls.
	runIDWaitTimeout = time.Minute
)

var scriptRunWorkflowVersion string

var scriptRunWorkflowCmd = &cobra.Command{
	Use:   "run-workflow",
	Short: "Publish the one-step workflow a library script version runs through",
	Long: `Running a library script now ('cfg steward run-script', the web script run
panel) runs its published one-step workflow: script-run.<script id>, one version
per script version, numbered as the script version. Its one script step pins the
script version; the targets and parameter values are given at each run.

A person who may publish (workflow:publish) publishes it once per script version
with 'cfg script run-workflow publish'. After a script version changes, its
workflow is stale and must be published again.`,
}

var scriptRunWorkflowPublishCmd = &cobra.Command{
	Use:   "publish <id> --version <version>",
	Short: "Save and publish the one-step workflow of a script version",
	Long: `Save and publish the one-step workflow of one library script version, so the
script version can be run now from cfg and the web UI.

The command reads the workflow's state, then:

  1. saves it when it is missing or stale (a presence check),
  2. publishes it through the workflow publish ceremony (a passkey tap of the
     authenticator; the controller binds the script version and its approval
     hash), unless it is already published,
  3. when the script version's permission list holds a permission beyond the
     script basic set, sets the workflow version's permission list to the
     script version's items (a presence check), unless it already holds exactly
     those items. A run of the version gets only what both lists hold.

Each step is a separate act with its own tap. The command does not run the
script. The workflow is saved in your own tenant.

--authenticator (or CFGMS_AUTHENTICATOR) is required: the controller accepts the
publish ceremony only over a passkey-authenticated web session, and the account
must hold workflow:read, workflow:write, workflow:publish and script:admin.

Examples:
  cfg script run-workflow publish backup-all --version 1.2.0 --authenticator agent-1`,
	Args: cobra.ExactArgs(1),
	RunE: runScriptRunWorkflowPublish,
}

func init() {
	c := scriptRunWorkflowPublishCmd
	c.Flags().StringVar(&scriptLibURL, "url", "", "Controller API URL; must be omitted or equal the authenticator's controller (env: CFGMS_API_URL)")
	c.Flags().StringVar(&scriptLibServerName, "server-name", "", "Override TLS server name for certificate verification")
	c.Flags().StringVar(&scriptRunWorkflowVersion, "version", "", "Exact script version (required)")
	_ = c.MarkFlagRequired("version")
	scriptRunWorkflowCmd.AddCommand(c)
	scriptCmd.AddCommand(scriptRunWorkflowCmd)
}

// errRunWorkflowPublishNeedsAuthenticator is returned, before any network call, when no
// authenticator is selected.
var errRunWorkflowPublishNeedsAuthenticator = errors.New(
	"cfg script run-workflow publish requires --authenticator <name> (or " + authenticatorEnvVar + "): " +
		"the controller accepts a publish ceremony only over a passkey-authenticated web session")

// scriptRunWorkflowPath is the run-workflow route of one script version, naming the
// tenant only when one is set.
func scriptRunWorkflowPath(id, version, tenant string) string {
	p := scriptVersionPath(id, version, "/run-workflow")
	if tenant != "" {
		p += "?tenant=" + url.QueryEscape(tenant)
	}
	return p
}

// callScriptRunWorkflow reads (GET) or saves (POST) the one-step workflow of script
// version id@version and refuses an answer that names another workflow or version.
func callScriptRunWorkflow(client *APIClient, method, id, version, tenant string) (*scriptRunWorkflowState, error) {
	data, err := automationCall(client, method, scriptRunWorkflowPath(id, version, tenant), nil)
	if err != nil {
		action := "read"
		if method == http.MethodPost {
			action = "save"
		}
		return nil, fmt.Errorf("failed to %s the run workflow of script %s version %s: %w", action, escapeControl(id), escapeControl(version), err)
	}
	var st scriptRunWorkflowState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("failed to decode the run workflow state: %w", err)
	}
	if st.WorkflowID != wfpkg.ScriptRunWorkflowName(id) || st.WorkflowVersion != version {
		return nil, fmt.Errorf("the controller answered for workflow %s %s, not %s %s; nothing was done",
			escapeControl(st.WorkflowID), escapeControl(st.WorkflowVersion), wfpkg.ScriptRunWorkflowName(id), version)
	}
	return &st, nil
}

// runWorkflowNotRunnable explains a state other than published and names exactly what
// to do. Nothing was run.
func runWorkflowNotRunnable(st *scriptRunWorkflowState, id, version, tenant string) error {
	where := "this tenant"
	if tenant != "" {
		where = "tenant " + tenant
	}
	var why string
	switch st.State {
	case runWorkflowStateForeign:
		return fmt.Errorf("an ancestor tenant holds the workflow name %s, so script %s cannot be run now in %s; nothing was run",
			st.WorkflowID, id, where)
	case runWorkflowStateMissing:
		why = "has no saved run workflow"
	case runWorkflowStateSaved:
		why = "has a run workflow that is saved but not published"
	case runWorkflowStateStale:
		why = "changed since its run workflow was saved or published (stale)"
	default:
		return fmt.Errorf("the run workflow of script %s version %s is in state %q; nothing was run", id, version, escapeControl(st.State))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "script %s version %s %s in %s, so it cannot be run now; nothing was run.\n", id, version, why, where)
	fmt.Fprintf(&b, "A person who may publish (workflow:publish) in %s publishes it with:\n", where)
	fmt.Fprintf(&b, "  cfg script run-workflow publish %s --version %s --authenticator <name>\n", id, version)
	b.WriteString("then run this command again.")
	if !st.MayPublish {
		b.WriteString(" Your account may not publish there.")
	}
	return errors.New(b.String())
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
// version with the run inputs, and returns the execution ID.
func startScriptRunWorkflow(ctx context.Context, client *APIClient, st *scriptRunWorkflowState, tenant, targets string, params map[string]string) (string, error) {
	if err := validateWorkflowName(st.WorkflowID); err != nil {
		return "", err
	}
	body, err := json.Marshal(map[string]any{"version": st.WorkflowVersion, "inputs": runWorkflowInputs(targets, params)})
	if err != nil {
		return "", fmt.Errorf("failed to encode request: %w", err)
	}
	res, err := workflowClientRequest(ctx, client, http.MethodPost, workflowExecutePath(st.WorkflowID, workflowTenantQuery(tenant)), body)
	if err != nil {
		return "", err
	}
	if err := workflowExpect(res, http.StatusAccepted, "run script", st.WorkflowID); err != nil {
		return "", err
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

func runScriptRunWorkflowPublish(cmd *cobra.Command, args []string) error {
	id, version := args[0], strings.TrimSpace(scriptRunWorkflowVersion)
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	auth, err := runWorkflowPublishAuthenticator(ctx, version)
	if err != nil {
		return err
	}
	client, err := getScriptLibClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}
	out := cmd.OutOrStdout()
	st, err := saveRunWorkflowIfNeeded(client, out, id, version)
	if err != nil {
		return err
	}
	if err := publishRunWorkflowIfNeeded(ctx, client, auth, out, id, version, st); err != nil {
		return err
	}
	return ensureRunWorkflowPermissions(client, out, id, version, st)
}

// runWorkflowPublishAuthenticator checks, before any network call, that an
// authenticator is selected and a version named, and loads the authenticator.
func runWorkflowPublishAuthenticator(ctx context.Context, version string) (*softauthn.Authenticator, error) {
	name := selectedAuthenticator()
	if name == "" {
		return nil, errRunWorkflowPublishNeedsAuthenticator
	}
	if version == "" {
		return nil, errors.New("--version is required: name the exact script version")
	}
	rec, err := loadRegisteredAuthenticator(ctx, name)
	if err != nil {
		return nil, err
	}
	return rec.authenticator()
}

// saveRunWorkflowIfNeeded reads the state and saves the workflow version when it is
// missing or stale (a tap). A name an ancestor holds is refused.
func saveRunWorkflowIfNeeded(client *APIClient, out io.Writer, id, version string) (*scriptRunWorkflowState, error) {
	st, err := callScriptRunWorkflow(client, http.MethodGet, id, version, "")
	if err != nil {
		return nil, err
	}
	switch st.State {
	case runWorkflowStateForeign:
		return nil, runWorkflowNotRunnable(st, id, version, "")
	case runWorkflowStateMissing, runWorkflowStateStale:
		if st, err = callScriptRunWorkflow(client, http.MethodPost, id, version, ""); err != nil {
			return nil, err
		}
		_, _ = fmt.Fprintf(out, "Saved %s %s\n", st.WorkflowID, st.WorkflowVersion)
	}
	return st, nil
}

// publishRunWorkflowIfNeeded publishes a saved workflow version through the publish
// ceremony, refusing to sign content other than the state named.
func publishRunWorkflowIfNeeded(ctx context.Context, client *APIClient, auth *softauthn.Authenticator, out io.Writer, id, version string, st *scriptRunWorkflowState) error {
	switch st.State {
	case runWorkflowStatePublished:
		_, _ = fmt.Fprintf(out, "%s %s is already published\n", st.WorkflowID, st.WorkflowVersion)
		return nil
	case runWorkflowStateSaved:
	default:
		return fmt.Errorf("the run workflow of script %s version %s is in state %q after saving; nothing was published", id, version, escapeControl(st.State))
	}
	if !st.MayPublish {
		return fmt.Errorf("%s %s is saved, but your account may not publish in this tenant (workflow:publish); a person who may publish runs this command", st.WorkflowID, st.WorkflowVersion)
	}
	result, err := publishWorkflowVersionExpecting(ctx, client, auth, st.WorkflowID, st.WorkflowVersion, st.ContentHash)
	if err != nil {
		return err
	}
	return writeWorkflowPublishResult(out, result, false)
}

// ensureRunWorkflowPermissions sets the list of the workflow version st names to the
// items of the script version's list when that list holds a permission beyond the
// script basic set, and the workflow version's list does not already hold exactly them.
func ensureRunWorkflowPermissions(client *APIClient, out io.Writer, id, version string, st *scriptRunWorkflowState) error {
	sp, err := scriptPermissionsCall(client, http.MethodGet, scriptVersionPath(id, version, "/permissions"), nil)
	if err != nil {
		return fmt.Errorf("failed to read the permission list of script %s version %s: %w", id, version, err)
	}
	if !beyondBasicSet(sp.Items, sp.BasicSet) {
		_, _ = fmt.Fprintln(out, "Permission list: the script version needs nothing beyond the script basic set")
		return nil
	}
	path, err := workflowPermissionsPath(st.WorkflowID, st.WorkflowVersion)
	if err != nil {
		return err
	}
	current, err := workflowPermissionsCall(client, http.MethodGet, path, nil)
	if err != nil {
		return fmt.Errorf("failed to read the permission list of %s %s: %w", st.WorkflowID, st.WorkflowVersion, err)
	}
	if current.ContentHash != st.ContentHash {
		return fmt.Errorf("%s %s holds other content than was published; its permission list was not changed", st.WorkflowID, st.WorkflowVersion)
	}
	if current.State == "edited" && sameItems(current.Items, sp.Items) {
		_, _ = fmt.Fprintf(out, "Permission list: already %s\n", permissionListText(current.Items))
		return nil
	}
	set, err := putWorkflowPermissions(client, path, current, append([]string{}, sp.Items...))
	if err != nil {
		return fmt.Errorf("failed to set the permission list of %s %s: %w", st.WorkflowID, st.WorkflowVersion, err)
	}
	_, _ = fmt.Fprintf(out, "Permission list set: %s\n", permissionListText(set.Items))
	return nil
}

// beyondBasicSet reports whether items holds a permission basic does not.
func beyondBasicSet(items, basic []string) bool {
	for _, it := range items {
		if !slices.Contains(basic, it) {
			return true
		}
	}
	return false
}

// sameItems reports whether a and b hold the same permissions, in any order.
func sameItems(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}
