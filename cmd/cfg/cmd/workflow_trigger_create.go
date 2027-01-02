// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// cfg workflow trigger create sets up a schedule or an event (webhook) trigger through
// POST /api/v1/triggers and its set-up check (Epic #6900). --script is the convenience
// for a library script: it names the script version's published one-step workflow
// (script-run-<id>, version = script version) and stores --target and each --param as
// the run inputs targets and param_<name>. Setting a trigger up decides who may start
// which content where; what a run may do comes from the version's permission list.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	wfpkg "github.com/cfgis/cfgms/features/workflow"
)

// Flags of cfg workflow trigger create.
var (
	triggerCreateWorkflow    string
	triggerCreateScript      string
	triggerCreateCron        string
	triggerCreateTimezone    string
	triggerCreateWebhookPath string
	triggerCreateDescription string
	triggerCreateInputs      []string
	triggerCreateTarget      string
	triggerCreateParams      []string
)

var workflowTriggerCreateCmd = &cobra.Command{
	Use:   "create <name> (--workflow <name> | --script <id>) --version <MAJOR.MINOR.PATCH> (--cron <expr> | --webhook-path <path>)",
	Short: "Set up a schedule or an event trigger of a published workflow version",
	Long: `Set up a trigger: a schedule (--cron, with --timezone) or an event (--webhook-path) that starts one
exact, published workflow version. You become its owner. You need the right to run the workflow in each tenant you
name (or the right to bind a named automation grant, whose reach then decides where it starts); a later change to your
access does not stop the trigger, only a revocation of what you set up does.

--workflow names the workflow; --input name=value (repeatable) stores a value the run gets.

--script names a library script: the trigger runs the script version's published one-step workflow
(script-run-<id>, version = the script version; a person must have published or approved the
script version with a tap, else set-up is refused). --target is the device selector inside each run tenant (required) and each --param
name=value is a literal parameter value. They are stored on the trigger and are the run inputs of
every fire; an event's payload never sets them, nor the tenant.

Without --scope, --tenants or --grant the trigger runs in your own tenant. A
trigger decides who may start which workflow version where. What a run may do comes from the
permission list of the workflow version it runs ('cfg workflow permissions'), not from the trigger.

The controller asks for a presence tap for this action, and cfg answers the challenge through its
normal step-up path. The output names the trigger id and its pinned version and content hash.

Examples:
  cfg workflow trigger create nightly-probe --script patch-probe --version 1.2.0 --target tag:web --param zone=eu --cron "0 2 * * *" --timezone Europe/Berlin
  cfg workflow trigger create on-ticket --script patch-probe --version 1.2.0 --target 'os:linux' --webhook-path /hooks/on-ticket
  cfg workflow trigger create weekly-report --workflow report --version 2.0.0 --input period=week --cron "0 6 * * 1"`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowTriggerCreate,
}

func init() {
	c := workflowTriggerCreateCmd
	addWorkflowTriggerConnectionFlags(c)
	addWorkflowTriggerTenantFlag(c)
	f := c.Flags()
	f.StringVar(&triggerCreateWorkflow, "workflow", "", "Workflow the trigger runs")
	f.StringVar(&triggerCreateScript, "script", "", "Library script whose one-step workflow the trigger runs")
	f.StringVar(&workflowTriggerOwnVersion, "version", "", "Workflow (or script) version to pin, MAJOR.MINOR.PATCH (required)")
	f.StringVar(&triggerCreateCron, "cron", "", "Schedule: a cron expression")
	f.StringVar(&triggerCreateTimezone, "timezone", "", "Schedule: the IANA time zone the cron expression is read in (default UTC)")
	f.StringVar(&triggerCreateWebhookPath, "webhook-path", "", "Event: the webhook path stored on the event trigger")
	f.StringVar(&triggerCreateDescription, "description", "", "Description of the trigger")
	f.StringArrayVar(&triggerCreateInputs, "input", nil, "With --workflow: a stored input value, name=value (repeatable)")
	f.StringVar(&triggerCreateTarget, "target", "", "With --script: the devices to run on, a selector inside each run tenant")
	f.StringArrayVar(&triggerCreateParams, "param", nil, "With --script: a script parameter value, name=value (repeatable)")
	f.StringVar(&workflowTriggerOwnScope, "scope", "", "Where the trigger runs: own or clients")
	f.StringSliceVar(&workflowTriggerOwnTenants, "tenants", nil, "Run in exactly these tenants (comma list, at most 200)")
	f.StringVar(&workflowTriggerOwnGrant, "grant", "", "Have this automation grant authorize the start instead of your own access")
	_ = c.MarkFlagRequired("version")
	c.MarkFlagsMutuallyExclusive("workflow", "script")
	c.MarkFlagsOneRequired("workflow", "script")
	c.MarkFlagsMutuallyExclusive("cron", "webhook-path")
	c.MarkFlagsOneRequired("cron", "webhook-path")
	c.MarkFlagsMutuallyExclusive("scope", "tenants")
	c.MarkFlagsMutuallyExclusive("input", "script")
	c.MarkFlagsMutuallyExclusive("target", "workflow")
	c.MarkFlagsMutuallyExclusive("param", "workflow")
	workflowTriggerCmd.AddCommand(c)
}

// triggerCreateWebhook is the webhook object of a create body.
type triggerCreateWebhook struct {
	Path    string `json:"path"`
	Enabled bool   `json:"enabled"`
}

// triggerCreateSchedule is the schedule object of a create body.
type triggerCreateSchedule struct {
	CronExpression string `json:"cron_expression"`
	Timezone       string `json:"timezone,omitempty"`
	Enabled        bool   `json:"enabled"`
}

// triggerCreateBody is the body of POST /api/v1/triggers.
type triggerCreateBody struct {
	Name            string                 `json:"name"`
	Description     string                 `json:"description,omitempty"`
	Type            string                 `json:"type"`
	WorkflowName    string                 `json:"workflow_name"`
	WorkflowVersion string                 `json:"workflow_version"`
	Variables       map[string]string      `json:"variables,omitempty"`
	Schedule        *triggerCreateSchedule `json:"schedule,omitempty"`
	Webhook         *triggerCreateWebhook  `json:"webhook,omitempty"`
	Scope           *triggerScopeView      `json:"scope,omitempty"`
	Authority       *triggerAuthorityView  `json:"authority,omitempty"`
}

// triggerCreateWorkflowAndInputs is the workflow the flags name and the variables to store:
// for --script the one-step workflow and its run inputs, else --workflow and each --input.
func triggerCreateWorkflowAndInputs() (string, map[string]string, error) {
	if triggerCreateScript == "" {
		if err := validateWorkflowName(triggerCreateWorkflow); err != nil {
			return "", nil, err
		}
		inputs, err := parseNamedValues("--input", triggerCreateInputs)
		if err != nil {
			return "", nil, err
		}
		// A script's one-step workflow named directly gets the same targets check as --script.
		if strings.HasPrefix(triggerCreateWorkflow, wfpkg.ScriptRunWorkflowPrefix) {
			if err := checkRunScriptTargets(inputs[wfpkg.ScriptRunTargetsInput]); err != nil {
				return "", nil, fmt.Errorf("--input targets: %w", err)
			}
		}
		return triggerCreateWorkflow, inputs, nil
	}
	if err := validateTriggerRef("--script", triggerCreateScript); err != nil {
		return "", nil, err
	}
	if err := checkRunScriptTargets(triggerCreateTarget); err != nil {
		return "", nil, err
	}
	params, err := parseNamedValues("--param", triggerCreateParams)
	if err != nil {
		return "", nil, err
	}
	name := wfpkg.ScriptRunWorkflowName(triggerCreateScript)
	if err := validateWorkflowName(name); err != nil {
		return "", nil, err
	}
	return name, runWorkflowInputs(triggerCreateTarget, params), nil
}

// parseNamedValues parses name=value flag values; a name given twice or empty is refused.
func parseNamedValues(flag string, values []string) (map[string]string, error) {
	out := make(map[string]string, len(values))
	for _, v := range values {
		name, value, ok := strings.Cut(v, "=")
		if !ok || name == "" {
			return nil, fmt.Errorf("%s %q invalid: expected name=value", flag, v)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("%s names %q twice", flag, name)
		}
		out[name] = value
	}
	return out, nil
}

// triggerCreateKind adds the schedule or the webhook the flags name to body: the webhook
// when eventFlag says that --webhook-path is given.
func triggerCreateKind(body *triggerCreateBody, eventFlag bool) error {
	if !eventFlag { // one of --cron and --webhook-path is given
		if strings.TrimSpace(triggerCreateCron) == "" {
			return fmt.Errorf("--cron must not be blank")
		}
		body.Type = "schedule"
		body.Schedule = &triggerCreateSchedule{CronExpression: triggerCreateCron, Timezone: triggerCreateTimezone, Enabled: true}
		return nil
	}
	if triggerCreateTimezone != "" {
		return fmt.Errorf("--timezone applies to a schedule (--cron) only")
	}
	if !strings.HasPrefix(triggerCreateWebhookPath, "/") {
		return fmt.Errorf("--webhook-path %q invalid: must start with '/'", triggerCreateWebhookPath)
	}
	if err := validateTriggerRef("--webhook-path", triggerCreateWebhookPath); err != nil {
		return err
	}
	body.Type = "webhook"
	body.Webhook = &triggerCreateWebhook{Path: triggerCreateWebhookPath, Enabled: true}
	return nil
}

// triggerCreateRequest builds the create body from the flags, refusing bad values before any request.
func triggerCreateRequest(cmd *cobra.Command, name string) (*triggerCreateBody, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("the trigger name must not be empty")
	}
	if err := validateTriggerVersion(workflowTriggerOwnVersion); err != nil {
		return nil, err
	}
	workflow, vars, err := triggerCreateWorkflowAndInputs()
	if err != nil {
		return nil, err
	}
	body := &triggerCreateBody{Name: name, Description: triggerCreateDescription, WorkflowName: workflow,
		WorkflowVersion: workflowTriggerOwnVersion, Variables: vars}
	if err := triggerCreateKind(body, cmd.Flags().Changed("webhook-path")); err != nil {
		return nil, err
	}
	if body.Scope, err = triggerScopeFromFlags(cmd); err != nil {
		return nil, err
	}
	if cmd.Flags().Changed("grant") {
		if err := validateTriggerRef("--grant", workflowTriggerOwnGrant); err != nil {
			return nil, err
		}
		body.Authority = &triggerAuthorityView{Kind: "grant", GrantID: workflowTriggerOwnGrant}
	}
	return body, nil
}

func runWorkflowTriggerCreate(cmd *cobra.Command, args []string) error {
	body, err := triggerCreateRequest(cmd, args[0])
	if err != nil {
		return err
	}
	tq, err := triggerTenantQuery(cmd)
	if err != nil {
		return err
	}
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("failed to encode create request: %w", err)
	}
	res, err := triggerCall(cmd, http.MethodPost, withTriggerQuery(triggerListPath, tq), "create trigger", "", data, http.StatusCreated)
	if err != nil {
		return err
	}
	return writeTriggerCreated(cmd, res.body, body)
}

// writeTriggerCreated prints the trigger the controller created: its id, the pinned version and
// content hash, what starts it, the stored inputs, the owner, scope and authority.
func writeTriggerCreated(cmd *cobra.Command, answer []byte, sent *triggerCreateBody) error {
	var t triggerRecord
	if err := json.Unmarshal(answer, &t); err != nil || t.ID == "" {
		return fmt.Errorf("the controller's answer carries no trigger id; check with 'cfg workflow trigger list'")
	}
	if t.WorkflowName != sent.WorkflowName || t.WorkflowVersion != sent.WorkflowVersion {
		return fmt.Errorf("the controller created trigger %s for %s %s, not %s %s; check it with 'cfg workflow trigger show %s'",
			triggerText(t.ID), triggerCell(t.WorkflowName), triggerCell(t.WorkflowVersion), sent.WorkflowName, sent.WorkflowVersion, triggerText(t.ID))
	}
	if automationJSON() {
		return printAutomationJSON(cmd, answer)
	}
	rows := triggerCreatedRows(t, sent.Variables)
	if err := writeTriggerLine(cmd.OutOrStdout(), "Trigger created"); err != nil {
		return err
	}
	return writeTriggerRows(cmd.OutOrStdout(), rows)
}

// triggerCreatedRows are the rows of a created trigger: id, type, workflow, the pinned version and
// content hash, what starts it, the stored inputs, the owner, scope, authority and status.
func triggerCreatedRows(t triggerRecord, inputs map[string]string) [][]string {
	rows := [][]string{
		{"id:", triggerCell(t.ID)}, {"type:", triggerCell(t.Type)}, {"workflow:", triggerCell(t.WorkflowName)},
		{"version:", triggerCell(t.WorkflowVersion)}, {"content_hash:", triggerCell(t.WorkflowHash)},
	}
	rows = append(rows, triggerStartRows(t)...)
	rows = append(rows, triggerInputRows(inputs)...)
	// No scope or authority in the answer is the default: the own tenant, the owner's authority.
	runsIn, runsAs := "own", "owner"
	if t.Scope != nil {
		runsIn = triggerRunsIn(t.Scope)
	}
	if t.Authority != nil {
		runsAs = triggerRunsAs(t.Authority)
	}
	return append(rows, []string{"owner:", triggerCell(t.Owner)}, []string{"runs_in:", runsIn},
		[]string{"runs_as:", runsAs}, []string{"status:", triggerCell(t.Status)})
}

// triggerStartRows is the cron expression with its time zone (UTC when none), or the webhook path.
func triggerStartRows(t triggerRecord) [][]string {
	var rows [][]string
	if s := t.Schedule; s != nil {
		tz := s.Timezone
		if tz == "" {
			tz = "UTC"
		}
		rows = append(rows, []string{"cron:", triggerCell(s.CronExpression) + " (" + triggerText(tz) + ")"})
	}
	if t.Webhook != nil {
		rows = append(rows, []string{"webhook_path:", triggerCell(t.Webhook.Path)})
	}
	return rows
}

// triggerInputRows lists the stored inputs, sorted by name.
func triggerInputRows(vars map[string]string) [][]string {
	names := make([]string, 0, len(vars))
	for k := range vars {
		names = append(names, k)
	}
	sort.Strings(names)
	rows := make([][]string, 0, len(names))
	for _, k := range names {
		rows = append(rows, []string{"input:", triggerText(k) + "=" + triggerText(vars[k])})
	}
	return rows
}
