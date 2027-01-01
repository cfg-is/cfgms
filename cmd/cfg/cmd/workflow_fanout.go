// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
)

// workflowFanoutIDRE is the shape of a fan-out id: "fo_" and 128 bits in hex.
var workflowFanoutIDRE = regexp.MustCompile(`^fo_[0-9a-f]{32}$`)

// workflowFanoutTimeout is the HTTP timeout of the start request, replacing the client's 30 seconds. The
// controller starts every target inside the request (at most 200), so it answers only when the last one
// has started; five minutes leaves 1.5 seconds per target and still ends a controller that hangs.
var workflowFanoutTimeout = 5 * time.Minute

var (
	// workflowFanoutTenants is the --tenants flag of cfg workflow fanout.
	workflowFanoutTenants []string
	// workflowFanoutAllClients is the --all-clients flag of cfg workflow fanout.
	workflowFanoutAllClients bool
)

// workflowFanoutCmd starts a stored workflow in several client tenants at once.
var workflowFanoutCmd = &cobra.Command{
	Use:   "fanout <name> (--tenants a,b,c | --all-clients)",
	Short: "Run a workflow of your tenant in several client tenants at once",
	Long: `Run the latest version of a workflow stored in your own tenant in every ACTIVE direct client tenant
(--all-clients; a suspended client gets no run) or in the tenants you name (--tenants a,b,c; repeatable). Give exactly one of the two. The
controller starts one run per tenant; each acts only in its tenant, with the permission list of the version
it runs, and is recorded there with its own outcome. Your permissions in each tenant authorize the start:
it needs workflow:execute and a presence tap, which cfg answers through its normal step-up path. A caller
of the root tenant cannot fan out.

Every named tenant is checked before anything starts: if one is unknown or outside your tenant subtree the
whole request is refused and nothing starts (the controller does not say which one).

Prints the fan-out id, the workflow and version, and one row per tenant, in the order the controller
returns them: TENANT, STATUS (started or refused), EXECUTION, REASON. Follow it with
'cfg workflow fanout-status <fanout-id>'.

EXIT CODE: the command exits non-zero when any tenant was refused. That answer comes after the controller
accepted the request, so a non-zero exit after the table means SOME RUNS DID START; read the table before
running it again, or the started tenants run twice. The same holds when the answer never arrives (the
connection drops or the 5 minute request timeout passes) or cannot be read: the controller starts every
target inside the request and goes on if cfg leaves, so the runs may have started. cfg says so; check
'cfg workflow fanout-list' before running it again.

--input takes key=value as for 'cfg workflow execute' (true and false are booleans, "quoted" text is
the text, anything else is a string) and gives the same values to every run. --output json prints the
controller's response unchanged.

Examples:
  # Every client tenant
  cfg workflow fanout patch-linux-fleet --all-clients --authenticator agent-1

  # Chosen client tenants
  cfg workflow fanout patch-linux-fleet --tenants client-1,client-2 --input ring=canary --authenticator agent-1`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowFanout,
}

// workflowFanoutStatusCmd shows one fan-out with the live state of each run.
var workflowFanoutStatusCmd = &cobra.Command{
	Use:   "fanout-status <fanout-id>",
	Short: "Show a fan-out and the live state of each run",
	Long: `Print a fan-out started by 'cfg workflow fanout': its workflow, version, state and one row per
tenant: TENANT, STATUS (pending, started or refused), EXECUTION, RUN STATUS (the run's live status), ENDED,
ERROR.

A fan-out in state "starting" can hold "pending" tenants: the controller stopped before it attempted them,
they were not started and are not resumed. The command says so.

The command exits non-zero when any tenant was refused or is pending, or any run failed.

Example:
  cfg workflow fanout-status fo_0123456789abcdef0123456789abcdef`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowFanoutStatus,
}

// workflowFanoutListCmd lists the fan-outs of the caller's tenant.
var workflowFanoutListCmd = &cobra.Command{
	Use:   "fanout-list",
	Short: "List the fan-outs of your tenant",
	Long: `Print the fan-outs of your tenant, newest first (at most 100): ID, WORKFLOW, VERSION, STARTED, STATE,
TARGETS (the number of tenants).

Example:
  cfg workflow fanout-list`,
	Args: cobra.NoArgs,
	RunE: runWorkflowFanoutList,
}

func init() {
	for _, c := range []*cobra.Command{workflowFanoutCmd, workflowFanoutStatusCmd, workflowFanoutListCmd} {
		addWorkflowTriggerConnectionFlags(c)
	}
	f := workflowFanoutCmd.Flags()
	f.StringSliceVar(&workflowFanoutTenants, "tenants", nil, "Client tenants to run in, comma-separated (repeatable)")
	f.BoolVar(&workflowFanoutAllClients, "all-clients", false, "Run in every active direct client tenant of your tenant (a suspended client gets no run)")
	f.StringArrayVar(&workflowExecuteInputs, "input", nil, "Value for a declared input as key=value (repeatable)")
	workflowCmd.AddCommand(workflowFanoutCmd, workflowFanoutStatusCmd, workflowFanoutListCmd)
}

// workflowFanoutTargetBody is the target part of the fan-out body from the flags, or a refusal
// when none or both of --tenants and --all-clients are given or a tenant is empty.
func workflowFanoutTargetBody(cmd *cobra.Command) (map[string]any, error) {
	tenantsGiven := cmd.Flags().Changed("tenants")
	switch {
	case tenantsGiven && workflowFanoutAllClients:
		return nil, fmt.Errorf("give exactly one of --tenants and --all-clients, not both")
	case !tenantsGiven && !workflowFanoutAllClients:
		return nil, fmt.Errorf("give exactly one of --tenants <a,b,c> and --all-clients")
	case workflowFanoutAllClients:
		return map[string]any{"all_clients": true}, nil
	}
	tenants := make([]string, 0, len(workflowFanoutTenants))
	for _, t := range workflowFanoutTenants {
		t = strings.TrimSpace(t)
		if t == "" {
			return nil, fmt.Errorf("--tenants must not contain an empty tenant id")
		}
		tenants = append(tenants, t)
	}
	if len(tenants) == 0 {
		return nil, fmt.Errorf("--tenants must name at least one tenant")
	}
	return map[string]any{"tenants": tenants}, nil
}

// workflowFanoutTarget is one tenant of a fan-out as the controller returns it.
type workflowFanoutTarget struct {
	TenantID    string `json:"tenant_id"`
	Status      string `json:"status"`
	ExecutionID string `json:"execution_id"`
	Reason      string `json:"reason"`
	Execution   *struct {
		Status  string     `json:"status"`
		EndTime *time.Time `json:"end_time"`
		Error   string     `json:"error"`
	} `json:"execution"`
}

// workflowFanoutRecord is the start answer, the get answer and a list entry of a fan-out; all three name the id fanout_id.
type workflowFanoutRecord struct {
	FanoutID     string                 `json:"fanout_id"`
	WorkflowName string                 `json:"workflow_name"`
	Version      string                 `json:"version"`
	OriginTenant string                 `json:"origin_tenant"`
	StartedAt    time.Time              `json:"started_at"`
	State        string                 `json:"state"`
	Targets      []workflowFanoutTarget `json:"targets"`
}

// workflowFanoutFailure is workflowFailure for the fan-out routes: a refused tenant refuses the whole
// request, and an ambiguous name cannot be resolved with a flag here.
func workflowFanoutFailure(action string, res *workflowResult, name string) error {
	e := parseWorkflowAPIError(res.status, res.body)
	switch e.code {
	case "TENANT_NOT_FOUND":
		return fmt.Errorf("%s: at least one named tenant is not available to you (unknown or outside your tenant subtree); nothing was started", action)
	case "WORKFLOW_NAME_AMBIGUOUS":
		return fmt.Errorf("%s: workflow %q is held by more than one tenant (%s); a fan-out runs the workflow stored in your own tenant, so nothing started", action, name, escapeControl(strings.Join(e.holders, ", ")))
	}
	return workflowFailure(action, e, name)
}

// workflowFanoutOutcomeUnknown is said when the request was sent but its answer was not received or not
// understood: the controller starts the runs inside the request and goes on if the client leaves.
const workflowFanoutOutcomeUnknown = "The runs may have started. Running this command again would start them again: " +
	"check 'cfg workflow fanout-list' (and 'cfg workflow fanout-status <fanout-id>') first."

// workflowFanoutRequestBody is the JSON body of the fan-out request: the target form and the inputs.
func workflowFanoutRequestBody(cmd *cobra.Command) ([]byte, error) {
	body, err := workflowFanoutTargetBody(cmd)
	if err != nil {
		return nil, err
	}
	inputs, err := parseWorkflowInputs(workflowExecuteInputs)
	if err != nil {
		return nil, err
	}
	if len(inputs) > 0 {
		body["inputs"] = inputs
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to encode fan-out request: %w", err)
	}
	return raw, nil
}

// sendWorkflowFanout sends the start request with the raised timeout. An error after the request was written
// and before the controller began to answer, or while reading its answer, leaves the outcome unknown: the
// error then says the runs may have started.
func sendWorkflowFanout(ctx context.Context, name string, raw []byte) (*workflowResult, error) {
	var inFlight atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest:         func(httptrace.WroteRequestInfo) { inFlight.Store(true) },
		GotFirstResponseByte: func() { inFlight.Store(false) },
	})
	res, err := workflowRequestTimeout(ctx, http.MethodPost, workflowsPath+"/"+url.PathEscape(name)+"/fanout", raw, workflowFanoutTimeout)
	if err != nil && (inFlight.Load() || errors.Is(err, errWorkflowResponseRead)) {
		return nil, fmt.Errorf("%w\n%s", err, workflowFanoutOutcomeUnknown)
	}
	return res, err
}

func runWorkflowFanout(cmd *cobra.Command, args []string) error {
	name := args[0]
	if err := validateWorkflowName(name); err != nil {
		return err
	}
	raw, err := workflowFanoutRequestBody(cmd)
	if err != nil {
		return err
	}
	res, err := sendWorkflowFanout(workflowCtx(cmd), name, raw)
	if err != nil {
		return err
	}
	if res.status != http.StatusAccepted {
		return workflowFanoutFailure("fan out workflow", res, name)
	}
	var rec workflowFanoutRecord
	if err := json.Unmarshal(res.body, &rec); err != nil || rec.FanoutID == "" {
		return fmt.Errorf("the controller accepted the fan-out but its answer cannot be read or carries no fanout_id\n%s", workflowFanoutOutcomeUnknown)
	}
	started, refused := countFanoutTargets(rec.Targets)
	if err := writeFanoutAnswer(cmd, res.body, rec, started, refused); err != nil {
		return err
	}
	if refused > 0 {
		return fmt.Errorf("%d of %d tenants were refused and %d started; the started runs are running and were not undone", refused, len(rec.Targets), started)
	}
	return nil
}

// writeFanoutAnswer prints the controller's body for --output json and the table otherwise.
func writeFanoutAnswer(cmd *cobra.Command, body []byte, rec workflowFanoutRecord, started, refused int) error {
	if automationJSON() {
		return printAutomationJSON(cmd, body)
	}
	return writeFanoutStarted(cmd, rec, started, refused)
}

// countFanoutTargets counts the started and the refused targets.
func countFanoutTargets(targets []workflowFanoutTarget) (started, refused int) {
	for _, t := range targets {
		switch t.Status {
		case "started":
			started++
		case "refused":
			refused++
		}
	}
	return started, refused
}

// writeFanoutStarted prints the fan-out header, the target table and the counts.
func writeFanoutStarted(cmd *cobra.Command, rec workflowFanoutRecord, started, refused int) error {
	if err := workflowRows(cmd, [][]string{
		{"Fan-out ID:", workflowCell(rec.FanoutID)},
		{"Workflow:", workflowCell(rec.WorkflowName)},
		{"Version:", workflowCell(rec.Version)},
	}); err != nil {
		return err
	}
	rows := [][]string{{"TENANT", "STATUS", "EXECUTION", "REASON"}}
	for _, t := range rec.Targets {
		rows = append(rows, []string{workflowCell(t.TenantID), workflowCell(t.Status), workflowCell(t.ExecutionID), workflowCell(t.Reason)})
	}
	if err := workflowRows(cmd, rows); err != nil {
		return err
	}
	return writeTriggerLine(cmd.OutOrStdout(), "%d started, %d refused", started, refused)
}

// workflowFanoutPath is the route of one fan-out after validating its id.
func workflowFanoutPath(id string) (string, error) {
	if !workflowFanoutIDRE.MatchString(id) {
		return "", fmt.Errorf("fan-out id %q invalid: must match %s", id, workflowFanoutIDRE.String())
	}
	return workflowsPath + "/fanouts/" + url.PathEscape(id), nil
}

func runWorkflowFanoutStatus(cmd *cobra.Command, args []string) error {
	path, err := workflowFanoutPath(args[0])
	if err != nil {
		return err
	}
	res, err := workflowRequest(workflowCtx(cmd), http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if res.status == http.StatusNotFound {
		return fmt.Errorf("fan-out %q not found", args[0])
	}
	if res.status != http.StatusOK {
		return workflowFanoutFailure("get fan-out", res, "")
	}
	var rec workflowFanoutRecord
	if err := json.Unmarshal(res.body, &rec); err != nil || rec.FanoutID == "" {
		return fmt.Errorf("the controller's fan-out record cannot be read or carries no fanout_id")
	}
	if automationJSON() {
		err = printAutomationJSON(cmd, res.body)
	} else {
		err = writeFanoutStatus(cmd, rec)
	}
	if err != nil {
		return err
	}
	if n := fanoutProblems(rec.Targets); n > 0 {
		return fmt.Errorf("%d of %d tenants were refused, are pending, or ran and failed", n, len(rec.Targets))
	}
	return nil
}

// fanoutProblems counts the targets that were refused, are pending, or whose run failed.
func fanoutProblems(targets []workflowFanoutTarget) int {
	n := 0
	for _, t := range targets {
		if t.Status == "refused" || t.Status == "pending" || (t.Execution != nil && t.Execution.Status == "failed") {
			n++
		}
	}
	return n
}

// writeFanoutStatus prints a fan-out record: header, the pending note and the target table.
func writeFanoutStatus(cmd *cobra.Command, rec workflowFanoutRecord) error {
	if err := workflowRows(cmd, [][]string{
		{"Fan-out ID:", workflowCell(rec.FanoutID)},
		{"Workflow:", workflowCell(rec.WorkflowName)},
		{"Version:", workflowCell(rec.Version)},
		{"Started:", triggerTime(&rec.StartedAt)},
		{"State:", workflowCell(rec.State)},
	}); err != nil {
		return err
	}
	rows := [][]string{{"TENANT", "STATUS", "EXECUTION", "RUN STATUS", "ENDED", "ERROR"}}
	pending := 0
	for _, t := range rec.Targets {
		runStatus, ended, errText := "-", "-", "-"
		if t.Execution != nil {
			runStatus, ended, errText = workflowCell(t.Execution.Status), triggerTime(t.Execution.EndTime), workflowCell(t.Execution.Error)
		}
		if t.Status == "pending" {
			pending++
		}
		rows = append(rows, []string{workflowCell(t.TenantID), workflowCell(t.Status), workflowCell(t.ExecutionID), runStatus, ended, errText})
	}
	if err := workflowRows(cmd, rows); err != nil {
		return err
	}
	if pending > 0 {
		return writeTriggerLine(cmd.OutOrStdout(), "%d tenant(s) are pending: they were not attempted and are not resumed.", pending)
	}
	return nil
}

// decodeFanoutList decodes the fan-out list and refuses an entry without a fanout_id.
func decodeFanoutList(body []byte) ([]workflowFanoutRecord, error) {
	var out struct {
		Fanouts []workflowFanoutRecord `json:"fanouts"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("failed to parse fan-out response")
	}
	for i, f := range out.Fanouts {
		if f.FanoutID == "" {
			return nil, fmt.Errorf("fan-out %d of the controller's list carries no fanout_id", i+1)
		}
	}
	return out.Fanouts, nil
}

func runWorkflowFanoutList(cmd *cobra.Command, _ []string) error {
	res, err := workflowRequest(workflowCtx(cmd), http.MethodGet, workflowsPath+"/fanouts", nil)
	if err != nil {
		return err
	}
	if res.status != http.StatusOK {
		return workflowFanoutFailure("list fan-outs", res, "")
	}
	fanouts, err := decodeFanoutList(res.body)
	if err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, res.body)
	}
	if len(fanouts) == 0 {
		return writeTriggerLine(cmd.OutOrStdout(), "No fan-outs.")
	}
	rows := [][]string{{"ID", "WORKFLOW", "VERSION", "STARTED", "STATE", "TARGETS"}}
	for _, f := range fanouts {
		rows = append(rows, []string{workflowCell(f.FanoutID), workflowCell(f.WorkflowName), workflowCell(f.Version),
			triggerTime(&f.StartedAt), workflowCell(f.State), strconv.Itoa(len(f.Targets))})
	}
	return workflowRows(cmd, rows)
}
