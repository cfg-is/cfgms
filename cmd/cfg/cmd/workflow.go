// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package cmd implements the CLI commands for cfg
package cmd

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/cfgis/cfgms/features/controller/clusterregistry"
	wfpkg "github.com/cfgis/cfgms/features/workflow"
)

//go:embed templates/promote-hv-role.yaml
var promoteHVRoleTemplateData []byte

// workflowNameRE bounds workflow names to a safe character set so they cannot
// inject path segments or query fragments when used to construct request URLs.
// Matches the controller's accepted name pattern: alphanumerics plus a small
// punctuation set, length 1–128. Enforced at parse time (defense in depth)
// AND the path segment is url.PathEscape'd at the sink (defense at the call).
var workflowNameRE = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)

// workflowExecutionIDRE bounds execution IDs to a safe character set to prevent
// path injection when constructing request URLs. url.PathEscape is applied at the
// sink as defense-in-depth.
var workflowExecutionIDRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

var (
	workflowURL         string
	workflowTLSInsecure bool
	workflowServerName  string

	workflowStatusWorkflow string
	workflowCancelWorkflow string

	workflowPromoteHVRoleCluster string
)

// workflowCmd is the parent command for workflow subcommands.
var workflowCmd = &cobra.Command{
	Use:   "workflow",
	Short: "Manage and run workflows",
	Long:  `Commands for submitting and executing workflow definitions on the controller.`,
}

// workflowRunCmd submits a workflow YAML file to the controller and triggers execution.
var workflowRunCmd = &cobra.Command{
	Use:   "run <file.yaml>",
	Short: "Submit and execute a workflow definition",
	Long: `Read a workflow definition YAML file, submit it to the controller, and trigger execution.

The command prints the execution ID returned by the controller and exits.

The file may be flat (name, steps, ... at the top level) or nested under a
top-level "workflow:" key. Durations are duration strings (2s, 5m); version,
when present, must be MAJOR.MINOR.PATCH. Unknown fields are rejected.

Without --url the controller comes from --authenticator, the saved session
(cfg connect / cfg login) or the admin bundle. --url (or CFGMS_API_URL) names
it instead: the command then signs in with the admin bundle, or, with
--authenticator, the URL must equal the authenticator's controller.

Examples:
  # Run a workflow on the controller of the saved session or the admin bundle
  cfg workflow run example-workflow.yaml

  # Optional override: name the controller; the command then signs in with the admin bundle
  cfg workflow run example-workflow.yaml --url=https://controller.example.com --bundle=/path/to/admin.bundle.yaml`,
	RunE: runWorkflow,
}

// workflowListCmd prints a table of workflow definitions registered on the controller.
var workflowListCmd = &cobra.Command{
	Use:   "list",
	Short: "List workflow definitions",
	Long: `Print a table of workflow definitions registered on the controller: name, version, step count,
origin tenant and a note.

ORIGIN is the tenant that holds the entry, or "-" for an entry of the tenant itself in its own list. When
the tenant also holds a workflow of the same name that a parent shares, its own entry shows its own tenant
as ORIGIN so the two can be told apart. NOTE marks how the entry is held: "inherited" (held by an ancestor
of the listed tenant), and for the version a parent tenant shares, "inherited, shared <version>,
read-only" (this tenant runs exactly that version and cannot change it). An entry of this tenant's own that
it shares with its descendants shows "shared: <version>".
--tenant lists a client tenant below yours; --output json prints the controller's response unchanged.

Without --url the controller comes from --authenticator, the saved session or the admin bundle; a URL
(--url or CFGMS_API_URL) names it instead and signs in with the admin bundle.

Examples:
  cfg workflow list
  cfg workflow list --tenant client-1

  # Optional override: name the controller; the command then signs in with the admin bundle
  cfg workflow list --url=https://controller.example.com --bundle=/path/to/admin.bundle.yaml`,
	RunE: runWorkflowList,
}

// workflowStatusCmd prints the status of a single workflow execution.
var workflowStatusCmd = &cobra.Command{
	Use:   "status <execution-id>",
	Short: "Show the status of a workflow execution",
	Long: `Print execution state, current step, started_at, and error for a workflow execution.

The execution ID is returned by 'cfg workflow run' and 'cfg workflow execute'. The status also shows the
tenant the execution ran in and its run record: who started it (kind and id), the authority, the version,
the owner tenant when the version belongs to another tenant, and whether it ran through a share. For an
execution in a client tenant pass --tenant; --origin names the holder when the workflow name is held by
several tenants.

Examples:
  cfg workflow status exec_1234_1 --workflow my-workflow
  cfg workflow status exec_1234_1 --workflow my-workflow --tenant client-1`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowStatus,
}

// workflowCancelCmd cancels a workflow execution that runs or waits for an approval.
var workflowCancelCmd = &cobra.Command{
	Use:   "cancel <execution-id>",
	Short: "Cancel a workflow execution that runs or waits for an approval",
	Long: `Cancel a workflow execution that runs or waits for an approval. The approval of a cancelled
execution can no longer be approved or rejected. Returns an error if the execution is already in a terminal state (completed, failed, or cancelled).

The execution ID is returned by 'cfg workflow run' and 'cfg workflow execute'. --tenant and --origin
select the tenant and the holder as for 'cfg workflow status'.

Examples:
  cfg workflow cancel exec_1234_1 --workflow my-workflow
  cfg workflow cancel exec_1234_1 --workflow my-workflow --tenant client-1`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowCancel,
}

// workflowPromoteHVRoleCmd submits the embedded promote-hv-role workflow template
// for a specific VM on a single host identified by the steward selector.
var workflowPromoteHVRoleCmd = &cobra.Command{
	Use:   "promote-hv-role <vmname> <host-selector>",
	Short: "Promote a Hyper-V VM from standalone to Failover Cluster role",
	Long: `Submit the promote-hv-role workflow for a specific VM on the host identified by
<host-selector>. The selector uses the same grammar as 'cfg steward' commands —
see docs/administration/cli-selectors.md for the full reference.

Selector forms:
  hv01                   bare hostname (exact match)
  name:es-hv0*           hostname glob
  acme-corp/hv01         hostname in the named tenant or a tenant below it
  id:<steward-id>        exact steward ID

The selector MUST resolve to exactly one steward; a selector matching zero or
more than one steward is always a hard error. Use a tenant-path prefix or
id:<steward-id> to disambiguate across tenants that share a hostname.

When the resolved host belongs to exactly one cluster, --cluster is optional.
When it belongs to more than one, --cluster is required to name which cluster
to promote the VM into.

The command prints the execution ID, which can be observed with:
  cfg workflow status <execution-id> --workflow promote-hv-role

Examples:
  # Unambiguous single-tenant host with one cluster:
  cfg workflow promote-hv-role MyVM hv01

  # Multi-tenant environment — use tenant path to disambiguate:
  cfg workflow promote-hv-role MyVM acme-corp/hv01

  # Host in multiple clusters — specify which cluster:
  cfg workflow promote-hv-role MyVM hv01 --cluster fc-east`,
	Args: cobra.ExactArgs(2),
	RunE: runWorkflowPromoteHVRole,
}

func init() {
	// Every verb takes the same connection flags. --url is an optional override: without
	// it the controller comes from the authenticator, the stored session or the bundle.
	for _, c := range []*cobra.Command{workflowRunCmd, workflowListCmd, workflowStatusCmd, workflowCancelCmd, workflowPromoteHVRoleCmd} {
		c.Flags().StringVar(&workflowURL, "url", "", "Controller API URL (env: CFGMS_API_URL)")
		c.Flags().BoolVar(&workflowTLSInsecure, "tls-insecure", false, "Skip TLS verification (development only, env: CFGMS_TLS_INSECURE)")
		c.Flags().StringVar(&workflowServerName, "server-name", "", "Override TLS server name for certificate verification")
	}

	workflowStatusCmd.Flags().StringVar(&workflowStatusWorkflow, "workflow", "", "Workflow name (required)")
	_ = workflowStatusCmd.MarkFlagRequired("workflow")

	workflowCancelCmd.Flags().StringVar(&workflowCancelWorkflow, "workflow", "", "Workflow name (required)")
	_ = workflowCancelCmd.MarkFlagRequired("workflow")

	workflowPromoteHVRoleCmd.Flags().StringVar(&workflowPromoteHVRoleCluster, "cluster", "", "Cluster name (required only to disambiguate a multi-cluster host)")

	addWorkflowTargetFlags(workflowStatusCmd)
	addWorkflowTargetFlags(workflowCancelCmd)
	workflowListCmd.Flags().StringVar(&workflowTargetTenant, "tenant", "", "List the workflows of this tenant below yours (a client tenant)")

	workflowCmd.AddCommand(workflowRunCmd, workflowListCmd, workflowStatusCmd, workflowCancelCmd, workflowPromoteHVRoleCmd)
}

// workflowDefinition is the local representation of a workflow YAML file.
// Fields mirror CreateWorkflowRequest on the server; kept local to avoid importing the server package.
// workflowDefinition is the workflow engine's own Workflow type (Issue #4577):
// decoding a file into it applies the engine's field names and types — "2s"
// durations become time.Duration — and its JSON encoding is exactly what POST
// /api/v1/workflows decodes, durations included. A CLI-local shape forwarded
// YAML values unchanged, so the controller rejected human-readable durations.
//
// The automation opt-in is a property of the saved version, not of the engine's
// Workflow, so the file shape adds it beside the definition: its JSON encoding is the
// CreateWorkflowRequest the controller decodes, preapproved_for_automation included.
type workflowDefinition struct {
	wfpkg.Workflow           `yaml:",inline"`
	PreapprovedForAutomation bool `yaml:"preapproved_for_automation,omitempty" json:"preapproved_for_automation,omitempty"`
}

// parseWorkflowFile decodes a workflow definition in either form the repo uses:
// flat (name, steps, ... at the top level — what the engine loads) or nested
// under a top-level "workflow:" key. Unknown fields are rejected, so a
// misspelled key fails here rather than being dropped on the way to the
// controller. The version must be a semantic version, as the controller
// requires; an absent version defaults to 1.0.0 there.
func parseWorkflowFile(data []byte) (workflowDefinition, error) {
	var probe map[string]interface{}
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return workflowDefinition{}, fmt.Errorf("failed to parse workflow YAML: %w", err)
	}

	var def workflowDefinition
	if _, wrapped := probe["workflow"]; wrapped && len(probe) == 1 {
		var wrapper workflowFileWrapper
		if err := decodeWorkflowStrict(data, &wrapper); err != nil {
			return workflowDefinition{}, err
		}
		def = wrapper.Workflow
	} else if err := decodeWorkflowStrict(data, &def); err != nil {
		return workflowDefinition{}, err
	}

	if def.Name == "" {
		return workflowDefinition{}, fmt.Errorf("workflow YAML must include a non-empty 'name' field")
	}
	if !workflowNameRE.MatchString(def.Name) {
		return workflowDefinition{}, fmt.Errorf("workflow name %q invalid: must match %s (alphanumerics, dot, underscore, hyphen; length 1–128)", def.Name, workflowNameRE.String())
	}
	if def.Version != "" {
		if _, err := wfpkg.ParseSemanticVersion(def.Version); err != nil {
			return workflowDefinition{}, fmt.Errorf("workflow version %q invalid: %w (use MAJOR.MINOR.PATCH, e.g. 1.0.0)", def.Version, err)
		}
	}
	return def, nil
}

func decodeWorkflowStrict(data []byte, out interface{}) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("failed to parse workflow YAML: %w", err)
	}
	return nil
}

// getWorkflowClient creates an API client using an active session or an admin mTLS bundle.
func getWorkflowClient() (*APIClient, error) {
	apiURL := strings.TrimSuffix(workflowURL, "/")
	if apiURL == "" {
		apiURL = os.Getenv("CFGMS_API_URL")
	}

	tlsInsecure := workflowTLSInsecure
	if !tlsInsecure {
		tlsInsecure = os.Getenv("CFGMS_TLS_INSECURE") == "true"
	}
	serverName := workflowServerName

	return requireSessionOrBundleClient(apiURL, tlsInsecure, serverName)
}

// submitWorkflow POSTs the workflow definition to the controller and executes it,
// printing the execution ID. executeBody is the raw JSON body for the execute
// endpoint — pass []byte("{}") for no variables. needed are permissions the saved
// version's permission list must hold before it runs (ensureWorkflowPermissions):
// cfg puts them on the list, which takes a presence check and needs the caller to
// hold them.
//
// url.PathEscape on the workflow name closes the SSRF path-injection sink
// (CWE-918); the workflowNameRE validation at call sites is defense-in-depth.
func submitWorkflow(ctx context.Context, client *APIClient, def workflowDefinition, executeBody []byte, needed ...string) error {
	body, err := json.Marshal(def)
	if err != nil {
		return fmt.Errorf("failed to marshal workflow: %w", err)
	}

	createResp, err := client.doRequest(ctx, http.MethodPost, "/api/v1/workflows", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create workflow: %w", err)
	}
	defer func() { _ = createResp.Body.Close() }()

	if createResp.StatusCode != http.StatusCreated {
		respBody, _ := io.ReadAll(createResp.Body)
		return fmt.Errorf("failed to create workflow: %s - %s", createResp.Status, string(respBody))
	}
	_, _ = io.Copy(io.Discard, createResp.Body)

	if len(needed) > 0 {
		if err := prepareSavedVersion(ctx, client, def, needed); err != nil {
			return err
		}
	}

	executePath := "/api/v1/workflows/" + url.PathEscape(def.Name) + "/execute"
	executeResp, err := client.doRequest(ctx, http.MethodPost, executePath, bytes.NewReader(executeBody))
	if err != nil {
		return fmt.Errorf("failed to execute workflow: %w", err)
	}
	defer func() { _ = executeResp.Body.Close() }()

	if executeResp.StatusCode != http.StatusAccepted {
		respBody, _ := io.ReadAll(executeResp.Body)
		return fmt.Errorf("failed to execute workflow: %s - %s", executeResp.Status, string(respBody))
	}

	var execResult struct {
		ExecutionID  string `json:"execution_id"`
		WorkflowName string `json:"workflow_name"`
		Status       string `json:"status"`
	}
	if err := json.NewDecoder(executeResp.Body).Decode(&execResult); err != nil {
		return fmt.Errorf("failed to parse execution response: %w", err)
	}

	fmt.Printf("Workflow submitted: %s\nExecution ID: %s\nStatus: %s\n",
		execResult.WorkflowName, execResult.ExecutionID, execResult.Status)
	return nil
}

func runWorkflow(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("workflow file argument is required")
	}

	filePath := args[0]
	// #nosec G304 -- the CLI operator explicitly selects the local workflow
	// definition to submit; this command only reads that requested file.
	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to read workflow file %q: %w", filePath, err)
	}

	def, err := parseWorkflowFile(data)
	if err != nil {
		return err
	}

	client, err := getWorkflowClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	return submitWorkflow(context.Background(), client, def, []byte("{}"))
}

// requireSingleSteward enforces the single-target constraint for promote-hv-role.
// It returns the one matching steward when len(matches) == 1, and a hard error
// listing all candidates when len(matches) > 1. len(matches) == 0 is never
// reached here because resolveActionTargets already errors before this is called.
func requireSingleSteward(matches []StewardInfo) (StewardInfo, error) {
	if len(matches) == 1 {
		return matches[0], nil
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "selector matched %d stewards; promote-hv-role requires exactly one target.\n", len(matches))
	fmt.Fprintf(&sb, "Matched stewards:\n")
	for _, m := range matches {
		key := stewardKey(m)
		if m.TenantID != "" {
			fmt.Fprintf(&sb, "  %s (tenant: %s)\n", key, m.TenantID)
		} else {
			fmt.Fprintf(&sb, "  %s\n", key)
		}
	}
	fmt.Fprintf(&sb, "Narrow the selector with a tenant-path prefix (e.g. acme-corp/hv01) or use id:<steward-id>.")
	return StewardInfo{}, fmt.Errorf("%s", sb.String())
}

// deriveHVPromoteCluster resolves the cluster name for a promote-hv-role operation
// by calling clusterregistry.ClustersFromFragments on the steward's DNA fragments.
//
// Outcomes:
//
//	0 candidates → error: host is not a cluster member
//	1 candidate  → use it; error if clusterOverride is set but mismatched
//	2+ candidates → require clusterOverride; error listing candidates when absent or mismatched
func deriveHVPromoteCluster(steward StewardInfo, clusterOverride string) (string, error) {
	var candidates []string
	if steward.DNA != nil {
		candidates = clusterregistry.ClustersFromFragments(steward.DNA.Fragments)
	}

	switch len(candidates) {
	case 0:
		return "", fmt.Errorf("host is not a member of any cluster; nothing to promote")
	case 1:
		clusterName := candidates[0]
		if clusterOverride != "" && clusterOverride != clusterName {
			return "", fmt.Errorf("--cluster %q does not match the host's only cluster %q", clusterOverride, clusterName)
		}
		return clusterName, nil
	default:
		if clusterOverride == "" {
			return "", fmt.Errorf("host belongs to multiple clusters (%s); use --cluster to disambiguate",
				strings.Join(candidates, ", "))
		}
		for _, name := range candidates {
			if name == clusterOverride {
				return clusterOverride, nil
			}
		}
		return "", fmt.Errorf("--cluster %q does not match any of the host's clusters (%s)",
			clusterOverride, strings.Join(candidates, ", "))
	}
}

// workflowFileWrapper wraps the top-level "workflow:" key used by the
// promote-hv-role.yaml template and the nested-form examples.
type workflowFileWrapper struct {
	Workflow workflowDefinition `yaml:"workflow"`
}

func runWorkflowPromoteHVRole(cmd *cobra.Command, args []string) error {
	vmName := args[0]
	selector := args[1]

	client, err := getWorkflowClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	matches, err := resolveActionTargets(context.Background(), client, selector)
	if err != nil {
		return err
	}

	steward, err := requireSingleSteward(matches)
	if err != nil {
		return err
	}

	clusterName, err := deriveHVPromoteCluster(steward, workflowPromoteHVRoleCluster)
	if err != nil {
		return err
	}

	def, err := parseWorkflowFile(promoteHVRoleTemplateData)
	if err != nil {
		return fmt.Errorf("failed to parse embedded promote-hv-role template: %w", err)
	}

	variables := map[string]interface{}{
		"vm_name":      vmName,
		"steward_id":   steward.ID,
		"cluster_name": clusterName,
		"tenant_id":    steward.TenantID,
	}
	executeBody, err := json.Marshal(map[string]interface{}{"variables": variables})
	if err != nil {
		return fmt.Errorf("failed to marshal execute body: %w", err)
	}

	return submitWorkflow(context.Background(), client, def, executeBody, promoteHVRolePermissions...)
}

// promoteHVRolePermissions is what the promote-hv-role version's permission list must
// hold: its set_ha_role and move_resource_to_cluster steps write steward config, and the
// move also writes the cluster's policies.
var promoteHVRolePermissions = []string{"cluster:write-policy", "steward:write-config"}

// prepareSavedVersion makes the version cfg saved for def hold needed on its
// permission list, prints what it added, and refuses unless def's name resolves to
// that version, the one the execute route will run.
func prepareSavedVersion(ctx context.Context, client *APIClient, def workflowDefinition, needed []string) error {
	added, err := ensureWorkflowPermissions(client, def, needed)
	if err != nil {
		return err
	}
	if len(added) > 0 {
		fmt.Printf("Permission list of %s %s changed: added %s\n", def.Name, savedWorkflowVersion(def), strings.Join(added, ", "))
	}
	return requireLatestVersion(ctx, client, def.Name, savedWorkflowVersion(def))
}

// savedWorkflowVersion is the version the controller saves def as: its own, or 1.0.0
// when it names none.
func savedWorkflowVersion(def workflowDefinition) string {
	if def.Version == "" {
		return "1.0.0"
	}
	return def.Version
}

func runWorkflowList(cmd *cobra.Command, args []string) error {
	query, err := workflowTargetQuery(cmd)
	if err != nil {
		return err
	}
	res, err := workflowRequest(workflowCtx(cmd), http.MethodGet, workflowsPath+query, nil)
	if err != nil {
		return err
	}
	if err := workflowExpect(res, http.StatusOK, "list workflows", ""); err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, res.body)
	}
	var result struct {
		Workflows []workflowListEntryView `json:"workflows"`
	}
	if err := json.Unmarshal(res.body, &result); err != nil {
		return fmt.Errorf("failed to parse response")
	}
	return writeWorkflowList(cmd, result.Workflows)
}

// workflowExecutionPath is the route of one execution of workflow name, with an optional suffix
// and the target query. name and execID are validated by the caller and escaped here.
func workflowExecutionPath(name, execID, suffix, query string) string {
	return workflowsPath + "/" + url.PathEscape(name) + "/executions/" + url.PathEscape(execID) + suffix + query
}

// workflowExecutionTarget validates the execution id and workflow name and returns the target query.
func workflowExecutionTarget(cmd *cobra.Command, execID, name string) (string, error) {
	if !workflowExecutionIDRE.MatchString(execID) {
		return "", fmt.Errorf("execution ID %q invalid: must match %s", execID, workflowExecutionIDRE.String())
	}
	if err := validateWorkflowName(name); err != nil {
		return "", err
	}
	return workflowTargetQuery(cmd)
}

// workflowExecutionStatus is the JSON shape of GET /api/v1/workflows/{name}/executions/{exec_id}.
type workflowExecutionStatus struct {
	ID           string                 `json:"id"`
	WorkflowName string                 `json:"workflow_name"`
	TenantID     string                 `json:"tenant_id"`
	Status       string                 `json:"status"`
	CurrentStep  string                 `json:"current_step,omitempty"`
	StartTime    time.Time              `json:"start_time"`
	Error        string                 `json:"error,omitempty"`
	RunRecord    *workflowRunRecordView `json:"run_record"`
}

func runWorkflowStatus(cmd *cobra.Command, args []string) error {
	execID, wfName := args[0], workflowStatusWorkflow
	query, err := workflowExecutionTarget(cmd, execID, wfName)
	if err != nil {
		return err
	}
	res, err := workflowRequest(workflowCtx(cmd), http.MethodGet, workflowExecutionPath(wfName, execID, "", query), nil)
	if err != nil {
		return err
	}
	if err := workflowExpectExecution(res, http.StatusOK, "get execution status", execID, wfName); err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, res.body)
	}
	var ex workflowExecutionStatus
	if err := json.Unmarshal(res.body, &ex); err != nil {
		return fmt.Errorf("failed to parse response")
	}
	return workflowRows(cmd, workflowStatusRows(ex))
}

// workflowExpectExecution is workflowExpect for the execution routes: a 404 that is not a tenant
// refusal says the execution was not found for the workflow.
func workflowExpectExecution(res *workflowResult, want int, action, execID, wfName string) error {
	if res.status == want {
		return nil
	}
	e := parseWorkflowAPIError(res.status, res.body)
	if res.status == http.StatusNotFound && e.code != "TENANT_NOT_FOUND" {
		return fmt.Errorf("execution %q not found for workflow %q", execID, wfName)
	}
	return workflowFailure(action, e, wfName)
}

// workflowStatusRows are the label/value rows of a status: the execution, then its run record.
func workflowStatusRows(ex workflowExecutionStatus) [][]string {
	rows := [][]string{
		{"execution_id:", workflowCell(ex.ID)},
		{"workflow:", workflowCell(ex.WorkflowName)},
		{"tenant:", workflowCell(ex.TenantID)},
		{"status:", workflowCell(ex.Status)},
		{"current_step:", workflowCell(ex.CurrentStep)},
		{"started_at:", ex.StartTime.UTC().Format(time.RFC3339)},
		{"error:", workflowCell(ex.Error)},
	}
	rec := ex.RunRecord
	if rec == nil {
		return append(rows, []string{"started_by:", "-"})
	}
	startedBy := "-"
	if rec.StartedBy.Kind != "" || rec.StartedBy.ID != "" {
		startedBy = escapeControl(rec.StartedBy.Kind + " " + rec.StartedBy.ID)
	}
	rows = append(rows,
		[]string{"started_by:", startedBy},
		[]string{"authority:", workflowCell(rec.Authority)},
		[]string{"version:", workflowCell(rec.Version)})
	for _, r := range workflowRecordTail(rec) {
		rows = append(rows, []string{strings.ToLower(strings.ReplaceAll(r[0], " ", "_")), r[1]})
	}
	return rows
}

func runWorkflowCancel(cmd *cobra.Command, args []string) error {
	execID, wfName := args[0], workflowCancelWorkflow
	query, err := workflowExecutionTarget(cmd, execID, wfName)
	if err != nil {
		return err
	}
	res, err := workflowRequest(workflowCtx(cmd), http.MethodPost, workflowExecutionPath(wfName, execID, "/cancel", query), nil)
	if err != nil {
		return err
	}
	if res.status == http.StatusConflict && parseWorkflowAPIError(res.status, res.body).code == "" {
		return fmt.Errorf("execution %q is already in a terminal state", execID)
	}
	if err := workflowExpectExecution(res, http.StatusOK, "cancel execution", execID, wfName); err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, res.body)
	}
	return writeTriggerLine(cmd.OutOrStdout(), "Cancelled execution %s", execID)
}
