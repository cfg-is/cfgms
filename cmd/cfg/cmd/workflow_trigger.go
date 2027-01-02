// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/spf13/cobra"
)

const (
	// maxTriggerErrorBodyBytes caps how much of a non-200 response body is read into an error.
	maxTriggerErrorBodyBytes = 64 << 10
	// maxTriggerResponseBytes caps how much of a 200 response body is decoded.
	maxTriggerResponseBytes = 16 << 20
	// triggerListPath is the controller's trigger list route and the parent of every trigger route.
	triggerListPath = "/api/v1/triggers"
)

// workflowTriggerLimit is the --limit flag of cfg workflow trigger executions.
var workflowTriggerLimit int

// triggerSchedule is the schedule object of a trigger as the controller returns it.
type triggerSchedule struct {
	CronExpression string     `json:"cron_expression"`
	Timezone       string     `json:"timezone"`
	Enabled        bool       `json:"enabled"`
	LastExecution  *time.Time `json:"last_execution"`
	NextExecution  *time.Time `json:"next_execution"`
}

// triggerRecord is the part of a controller trigger the CLI prints.
type triggerRecord struct {
	ID           string           `json:"id"`
	Name         string           `json:"name"`
	Type         string           `json:"type"`
	Status       string           `json:"status"`
	WorkflowName string           `json:"workflow_name"`
	Ownerless    bool             `json:"ownerless"`
	Schedule     *triggerSchedule `json:"schedule"`

	Owner           string                `json:"owner"`
	WorkflowVersion string                `json:"workflow_version"`
	WorkflowHash    string                `json:"workflow_hash"`
	Webhook         *triggerWebhookView   `json:"webhook"`
	Scope           *triggerScopeView     `json:"scope"`
	Authority       *triggerAuthorityView `json:"authority"`
	AuthorizedBy    string                `json:"authorized_by"`
	AuthorizedAt    *time.Time            `json:"authorized_at"`
	Attention       []string              `json:"attention"`
	StatusReason    string                `json:"status_reason"`
	Stopped         *triggerStoppedView   `json:"stopped"`
	LastFire        *triggerLastFireView  `json:"last_fire"`
	// PinnedPublication is the list's and the read's publication state of an enabled
	// trigger's pinned version.
	PinnedPublication *publicationStateView `json:"pinned_publication"`
}

// triggerWebhookView is the part of a trigger's webhook object the CLI prints.
type triggerWebhookView struct {
	Path string `json:"path"`
}

// triggerListResponse is the JSON shape of GET /api/v1/triggers.
type triggerListResponse struct {
	Triggers []triggerRecord `json:"triggers"`
}

// triggerExecutionRecord is one trigger execution as the controller returns it.
type triggerExecutionRecord struct {
	ID                  string     `json:"id"`
	Status              string     `json:"status"`
	TenantID            string     `json:"tenant_id"`
	StartTime           time.Time  `json:"start_time"`
	EndTime             *time.Time `json:"end_time"`
	WorkflowExecutionID string     `json:"workflow_execution_id"`
	Error               string     `json:"error"`
}

// triggerExecutionsResponse is the JSON shape of GET /api/v1/triggers/{id}/executions.
type triggerExecutionsResponse struct {
	Executions []triggerExecutionRecord `json:"executions"`
}

// triggerStatusResponse is the JSON shape of the enable and disable routes.
type triggerStatusResponse struct {
	Status string `json:"status"`
}

// workflowTriggerCmd groups the commands that inspect and switch workflow triggers.
var workflowTriggerCmd = &cobra.Command{
	Use:   "trigger",
	Short: "Inspect and enable or disable workflow triggers",
	Long:  `Commands for listing workflow triggers, showing one, printing its recent fires, and enabling or disabling it.`,
}

// workflowTriggerListCmd prints a table of the triggers registered on the controller.
var workflowTriggerListCmd = &cobra.Command{
	Use:   "list",
	Short: "List workflow triggers",
	Long: `Print a table of workflow triggers, sorted by name: id, name, type, status, workflow, the next
execution time the controller reports for the trigger, the pinned version, the owner, where it runs
(RUNS IN: own, clients or N tenants), who authorizes its start (RUNS AS: owner or grant <id>) and
what needs attention (ATTENTION: owner_unknown, not_pinned, stopped, schedule_off, cannot_run). "-"
marks a value the controller does not report.

--attention owner_unknown|not_pinned|stopped|schedule_off|cannot_run|any lists only the triggers
that need that attention (any: every trigger that shows something under ATTENTION, also a pinned
version to publish); a trigger with no owner or no pinned version does not fire until someone claims
it, and 'cfg workflow trigger show <id>' says why one marked cannot_run or stopped does not.

Examples:
  cfg workflow trigger list --url=https://controller.example.com
  cfg workflow trigger list --attention any`,
	Args: cobra.NoArgs,
	RunE: runWorkflowTriggerList,
}

// workflowTriggerShowCmd prints the fields of one trigger.
var workflowTriggerShowCmd = &cobra.Command{
	Use:   "show <id>",
	Short: "Show one workflow trigger",
	Long: `Print the id, name, type, status and workflow of a trigger. A trigger with a schedule also shows its
cron expression, whether the schedule is enabled, and the last and next execution times the
controller reports ("-" when it reports none). Then its owner, pinned version, scope (with the
tenant list), authority (with the grant's tenant), who authorized it and when, what needs attention
(with, for an active trigger whose pinned version's publication does not verify, what to publish and
why), why it cannot run (a schedule whose date never comes or a pinned version that was deleted, for
example) or why its schedule was stopped after failed starts, why the controller stopped the trigger
(for one revoked with its owner's access, who revoked it and when), and the last time it fired: the
outcome and reason, the run in each tenant (for a run that did not start, why, and its execution id
when one was recorded), the tenants dropped and the fan-out id.

Examples:
  cfg workflow trigger show nightly-backup --url=https://controller.example.com
  cfg workflow trigger show nightly-backup`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowTriggerShow,
}

// workflowTriggerExecutionsCmd prints the execution history of one trigger.
var workflowTriggerExecutionsCmd = &cobra.Command{
	Use:   "executions <id>",
	Short: "List the recent fires of a workflow trigger",
	Long: `Print a table of the trigger's recent fires, newest first, from the controller's durable
record: every schedule firing and run now, one row per run it started (or
failed to start, or refused). Columns: id, status, tenant the run started in, start and end
time, workflow execution id and error (the reason code of a skipped fire or of a failed
start; a start the engine refused keeps the execution id of the refused run).
--limit caps the rows, one per run (a fire that started runs in many tenants can fill the
default limit); the controller keeps the 50 most recent fires, and a fire of more than 20
tenants keeps its first 20 runs.

The workflow execution id is the id 'cfg workflow status <execution-id> --workflow <name>' takes.

Examples:
  cfg workflow trigger executions nightly-backup --limit 10 --url=https://controller.example.com
  cfg workflow trigger executions nightly-backup`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowTriggerExecutions,
}

// workflowTriggerDisableCmd switches a trigger off.
var workflowTriggerDisableCmd = &cobra.Command{
	Use:   "disable <id>",
	Short: "Disable a workflow trigger",
	Long: `Disable a trigger and print the status the controller returns. Disabling takes no presence tap.

Examples:
  cfg workflow trigger disable nightly-backup --url=https://controller.example.com
  cfg workflow trigger disable nightly-backup`,
	Args: cobra.ExactArgs(1),
	RunE: newWorkflowTriggerToggleRun("disable", "disabled"),
}

// workflowTriggerEnableCmd switches a trigger on.
var workflowTriggerEnableCmd = &cobra.Command{
	Use:   "enable <id>",
	Short: "Enable a workflow trigger",
	Long: `Enable a trigger and print the status the controller returns. The controller asks for a
presence tap for this action, and cfg answers the challenge through its normal step-up path.

A trigger an administrator revoked with its owner's access (stopped with owner_access_revoked)
cannot be enabled: the controller refuses with 409 TRIGGER_REVOKED. A person must claim it with
'cfg workflow trigger claim <id> --version <version>'.

Examples:
  cfg workflow trigger enable nightly-backup --url=https://controller.example.com
  cfg workflow trigger enable nightly-backup`,
	Args: cobra.ExactArgs(1),
	RunE: newWorkflowTriggerToggleRun("enable", "enabled"),
}

func init() {
	verbs := []*cobra.Command{
		workflowTriggerListCmd, workflowTriggerShowCmd, workflowTriggerExecutionsCmd,
		workflowTriggerDisableCmd, workflowTriggerEnableCmd,
	}
	for _, v := range verbs {
		addWorkflowTriggerConnectionFlags(v)
		addWorkflowTriggerTenantFlag(v)
	}
	workflowTriggerExecutionsCmd.Flags().IntVar(&workflowTriggerLimit, "limit", 50, "Maximum number of executions to print")

	workflowTriggerCmd.AddCommand(verbs...)
	workflowCmd.AddCommand(workflowTriggerCmd)
}

// addWorkflowTriggerConnectionFlags registers the controller connection flags on a trigger verb.
func addWorkflowTriggerConnectionFlags(c *cobra.Command) {
	f := c.Flags()
	f.StringVar(&workflowURL, "url", "", "Controller API URL (env: CFGMS_API_URL)")
	f.BoolVar(&workflowTLSInsecure, "tls-insecure", false, "Skip TLS verification (development only, env: CFGMS_TLS_INSECURE)")
	f.StringVar(&workflowServerName, "server-name", "", "Override TLS server name for certificate verification")
}

// addWorkflowTriggerTenantFlag registers --tenant on a trigger verb, bound to the same value as the
// --tenant of the stored-workflow verbs so workflowTargetQuery reads it.
func addWorkflowTriggerTenantFlag(c *cobra.Command) {
	c.Flags().StringVar(&workflowTargetTenant, "tenant", "",
		"Act on the triggers of this tenant (a root-scoped caller names the tenant; needs an active tenant crossing)")
}

// triggerTenantQuery is the "tenant=<id>" query part of --tenant ("" when it is absent). The value is
// checked by workflowTargetQuery and must carry no whitespace or control characters.
func triggerTenantQuery(cmd *cobra.Command) (string, error) {
	q, err := workflowTargetQuery(cmd)
	if err != nil || q == "" {
		return "", err
	}
	if err := validateTriggerRef("--tenant", workflowTargetTenant); err != nil {
		return "", err
	}
	return strings.TrimPrefix(q, "?"), nil
}

// withTriggerQuery appends the non-empty query parts to path.
func withTriggerQuery(path string, parts ...string) string {
	var kept []string
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	if len(kept) == 0 {
		return path
	}
	return path + "?" + strings.Join(kept, "&")
}

// triggerNextRun is the next run of a trigger, "-" unless it is active: a stopped or paused trigger
// does not fire at the time its schedule names.
func triggerNextRun(t triggerRecord) string {
	if t.Schedule == nil || t.Status != "active" {
		return "-"
	}
	return triggerTime(t.Schedule.NextExecution)
}

// validateWorkflowTriggerID applies the controller's trigger id rule plus the empty id and ".",
// which url.PathEscape leaves alone and the router would clean into the list route.
func validateWorkflowTriggerID(id string) error {
	if id == "" || id == "." || strings.ContainsAny(id, "/\\") || strings.Contains(id, "..") {
		return fmt.Errorf("trigger id %q invalid: must not be empty or '.', and must not contain '/', '\\' or '..'", id)
	}
	return nil
}

// workflowTriggerPath returns the route of one trigger, or an error for an id the rule refuses.
func workflowTriggerPath(id, suffix string) (string, error) {
	if err := validateWorkflowTriggerID(id); err != nil {
		return "", err
	}
	return triggerListPath + "/" + url.PathEscape(id) + suffix, nil
}

// callWorkflowTrigger sends one request to the controller and decodes a 200 body into out.
// A non-empty id turns a 404 into a "not found" error naming it.
func callWorkflowTrigger(ctx context.Context, method, path, id string, out any) error {
	body, err := callWorkflowTriggerRaw(ctx, method, path, id)
	if err != nil {
		return err
	}
	return decodeTriggerJSON(body, out)
}

// callWorkflowTriggerRaw is callWorkflowTrigger returning the 200 body undecoded.
func callWorkflowTriggerRaw(ctx context.Context, method, path, id string) ([]byte, error) {
	client, err := getWorkflowClient()
	if err != nil {
		return nil, fmt.Errorf("failed to create API client: %w", err)
	}
	resp, err := client.doRequest(ctx, method, path, nil)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	switch {
	case resp.StatusCode == http.StatusNotFound && id != "":
		return nil, fmt.Errorf("trigger %q not found", id)
	case resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusBadRequest:
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxTriggerErrorBodyBytes))
		switch e := parseWorkflowAPIError(resp.StatusCode, raw); e.code {
		case "TRIGGER_REVOKED":
			return nil, fmt.Errorf("trigger %s: %s", triggerText(id), triggerCodeSentences[e.code])
		case "schedule_invalid":
			return nil, fmt.Errorf("trigger %s: %s", triggerText(id), triggerText(e.message))
		}
		return nil, fmt.Errorf("controller returned %s: %s", triggerText(resp.Status), readTriggerErrorBody(bytes.NewReader(raw), maxTriggerErrorBodyBytes))
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("controller returned %s: %s", triggerText(resp.Status), readTriggerErrorBody(resp.Body, maxTriggerErrorBodyBytes))
	}
	return readTriggerBody(resp.Body, maxTriggerResponseBytes)
}

// readTriggerJSON decodes a response body of at most limit bytes into out and refuses a longer one.
func readTriggerJSON(r io.Reader, limit int64, out any) error {
	body, err := readTriggerBody(r, limit)
	if err != nil {
		return err
	}
	return decodeTriggerJSON(body, out)
}

// readTriggerBody reads a response body of at most limit bytes and refuses a longer one.
func readTriggerBody(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("controller response is larger than %d bytes", limit)
	}
	return body, nil
}

// decodeTriggerJSON decodes a response body into out.
func decodeTriggerJSON(body []byte, out any) error {
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("failed to parse response: %w", err)
	}
	return nil
}

// readTriggerErrorBody returns the filtered, trimmed start of an error body, marked when it is cut at limit bytes.
func readTriggerErrorBody(r io.Reader, limit int64) string {
	body, _ := io.ReadAll(io.LimitReader(r, limit+1))
	text := triggerText(strings.TrimSpace(cutText(string(body), int(limit))))
	if int64(len(body)) > limit {
		text += " [truncated]"
	}
	return text
}

// triggerText returns s with control characters, bidi and other invisible format characters replaced
// by '?': sanitizeTerminal replaces the control and bidirectional characters, and this adds the other
// format characters and the Unicode line separators.
func triggerText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return '?'
		}
		return r
	}, sanitizeTerminal(s))
}

// triggerCell makes a controller-supplied string safe to print, with "-" for an empty one.
func triggerCell(s string) string {
	if s == "" {
		return "-"
	}
	return triggerText(s)
}

// triggerTime formats a time as RFC3339 UTC, with "-" for a nil or zero time.
func triggerTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

// writeTriggerRows prints rows as an aligned table.
func writeTriggerRows(out io.Writer, rows [][]string) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, row := range rows {
		if _, err := fmt.Fprintln(w, strings.Join(row, "\t")); err != nil {
			return fmt.Errorf("failed to write output: %w", err)
		}
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("failed to write output: %w", err)
	}
	return nil
}

// writeTriggerLine prints one line.
func writeTriggerLine(out io.Writer, format string, args ...any) error {
	if _, err := fmt.Fprintf(out, format+"\n", args...); err != nil {
		return fmt.Errorf("failed to write output: %w", err)
	}
	return nil
}

func runWorkflowTriggerList(cmd *cobra.Command, _ []string) error {
	attention := ""
	if cmd.Flags().Changed("attention") {
		if err := validateTriggerAttention(workflowTriggerAttention); err != nil {
			return err
		}
		attention = "attention=" + url.QueryEscape(workflowTriggerAttention)
	}
	tq, err := triggerTenantQuery(cmd)
	if err != nil {
		return err
	}
	path := withTriggerQuery(triggerListPath, attention, tq)
	body, err := callWorkflowTriggerRaw(cmd.Context(), http.MethodGet, path, "")
	if err != nil {
		return err
	}
	var result triggerListResponse
	if err := decodeTriggerJSON(body, &result); err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, body)
	}
	if len(result.Triggers) == 0 {
		return writeTriggerLine(cmd.OutOrStdout(), "No triggers.")
	}
	return writeTriggerRows(cmd.OutOrStdout(), triggerListRows(result.Triggers))
}

// triggerListRows sorts triggers by name, then id, and returns the list table with
// its header row.
func triggerListRows(triggers []triggerRecord) [][]string {
	sort.SliceStable(triggers, func(i, j int) bool {
		a, b := triggers[i], triggers[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ID < b.ID
	})
	rows := [][]string{{"ID", "NAME", "TYPE", "STATUS", "WORKFLOW", "NEXT RUN", "VERSION", "OWNER", "RUNS IN", "RUNS AS", "ATTENTION"}}
	for _, t := range triggers {
		rows = append(rows, triggerListRow(t))
	}
	return rows
}

// triggerListRow is one row of the trigger list table.
func triggerListRow(t triggerRecord) []string {
	return []string{triggerCell(t.ID), triggerCell(t.Name), triggerCell(t.Type),
		triggerCell(t.Status), triggerCell(t.WorkflowName), triggerNextRun(t), triggerCell(t.WorkflowVersion), triggerCell(t.Owner),
		triggerRunsIn(t.Scope), triggerRunsAs(t.Authority),
		triggerListAttention(t)}
}

// triggerListAttention is the ATTENTION cell of the list: the attention markers and, for
// an enabled trigger whose pinned version's publication does not verify now, what to
// publish (publicationNote).
func triggerListAttention(t triggerRecord) string {
	text := triggerAttentionText(t.Attention)
	note := publicationNote(t.PinnedPublication)
	switch {
	case note == "":
		return text
	case text == "-":
		return note
	}
	return text + "," + note
}

func runWorkflowTriggerShow(cmd *cobra.Command, args []string) error {
	id := args[0]
	path, err := workflowTriggerPath(id, "")
	if err != nil {
		return err
	}
	tq, err := triggerTenantQuery(cmd)
	if err != nil {
		return err
	}
	body, err := callWorkflowTriggerRaw(cmd.Context(), http.MethodGet, withTriggerQuery(path, tq), id)
	if err != nil {
		return err
	}
	var t triggerRecord
	if err := decodeTriggerJSON(body, &t); err != nil {
		return err
	}
	if t.ID != id {
		return fmt.Errorf("controller did not return trigger %q (got id %q)", id, t.ID)
	}
	if automationJSON() {
		return printAutomationJSON(cmd, body)
	}
	rows := [][]string{
		{"id:", triggerCell(t.ID)}, {"name:", triggerCell(t.Name)}, {"type:", triggerCell(t.Type)},
		{"status:", triggerCell(t.Status)}, {"workflow:", triggerCell(t.WorkflowName)},
	}
	if t.Ownerless {
		rows = append(rows, []string{"ownerless:", "true"})
	}
	if s := t.Schedule; s != nil {
		rows = append(rows,
			[]string{"cron:", triggerCell(s.CronExpression)},
			[]string{"schedule_enabled:", strconv.FormatBool(s.Enabled)},
			[]string{"last_run:", triggerTime(s.LastExecution)},
			[]string{"next_run:", triggerNextRun(t)})
	}
	rows = append(rows, triggerOwnershipRows(t)...)
	return writeTriggerRows(cmd.OutOrStdout(), rows)
}

func runWorkflowTriggerExecutions(cmd *cobra.Command, args []string) error {
	id := args[0]
	path, err := workflowTriggerPath(id, "/executions")
	if err != nil {
		return err
	}
	if workflowTriggerLimit < 1 {
		return fmt.Errorf("--limit must be at least 1, got %d", workflowTriggerLimit)
	}
	tq, err := triggerTenantQuery(cmd)
	if err != nil {
		return err
	}
	var result triggerExecutionsResponse
	if err := callWorkflowTrigger(cmd.Context(), http.MethodGet, withTriggerQuery(path, "limit="+strconv.Itoa(workflowTriggerLimit), tq), id, &result); err != nil {
		return err
	}
	if len(result.Executions) == 0 {
		return writeTriggerLine(cmd.OutOrStdout(), "No executions.")
	}
	rows := [][]string{{"ID", "STATUS", "TENANT", "STARTED", "ENDED", "WORKFLOW EXECUTION", "ERROR"}}
	for _, e := range result.Executions {
		rows = append(rows, []string{triggerCell(e.ID), triggerCell(e.Status), triggerCell(e.TenantID), triggerTime(&e.StartTime),
			triggerTime(e.EndTime), triggerCell(e.WorkflowExecutionID), triggerCell(e.Error)})
	}
	return writeTriggerRows(cmd.OutOrStdout(), rows)
}

// newWorkflowTriggerToggleRun returns the run function of enable or disable: verb is the route
// suffix and past the word printed on success.
func newWorkflowTriggerToggleRun(verb, past string) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		id := args[0]
		path, err := workflowTriggerPath(id, "/"+verb)
		if err != nil {
			return err
		}
		tq, err := triggerTenantQuery(cmd)
		if err != nil {
			return err
		}
		var result triggerStatusResponse
		if err := callWorkflowTrigger(cmd.Context(), http.MethodPost, withTriggerQuery(path, tq), id, &result); err != nil {
			return err
		}
		return writeTriggerLine(cmd.OutOrStdout(), "Trigger %s %s (status: %s)", triggerText(id), past, triggerText(result.Status))
	}
}
