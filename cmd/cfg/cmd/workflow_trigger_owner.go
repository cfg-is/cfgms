// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"
)

// maxTriggerScopeTenants is the most tenants a trigger scope may name.
const maxTriggerScopeTenants = 200

// triggerAttentionValues are the values of list --attention.
var triggerAttentionValues = []string{"owner_unknown", "not_pinned", "stopped", "schedule_off", "cannot_run", "any"}

var (
	// workflowTriggerAttention is the --attention flag of cfg workflow trigger list.
	workflowTriggerAttention string
	// workflowTriggerOwn* are the flags of claim and set.
	workflowTriggerOwnVersion        string
	workflowTriggerOwnScope          string
	workflowTriggerOwnTenants        []string
	workflowTriggerOwnGrant          string
	workflowTriggerOwnOwnerAuthority bool
	workflowTriggerOwnScheduleOn     bool
)

// triggerScopeView is the scope of a trigger: the tenants it runs in.
type triggerScopeView struct {
	Mode    string   `json:"mode"`
	Tenants []string `json:"tenants,omitempty"`
}

// triggerAuthorityView is whose authority a trigger's runs start under.
type triggerAuthorityView struct {
	Kind        string `json:"kind"`
	GrantID     string `json:"grant_id,omitempty"`
	GrantTenant string `json:"grant_tenant,omitempty"`
}

// triggerStoppedView says why and when the controller stopped a trigger.
type triggerStoppedView struct {
	Reason string     `json:"reason"`
	At     *time.Time `json:"at"`
	// By is the administrator who revoked the trigger with its owner's access.
	By string `json:"by,omitempty"`
}

// triggerLastFireView is the outcome of the last time a trigger fired.
type triggerLastFireView struct {
	Publication  *publicationStateView `json:"publication"`
	At           *time.Time            `json:"at"`
	Outcome      string                `json:"outcome"`
	Reason       string                `json:"reason"`
	Since        *time.Time            `json:"since"`
	Targets      []string              `json:"targets"`
	ExecutionIDs []string              `json:"execution_ids"`
	FanoutID     string                `json:"fanout_id"`
	Dropped      []struct {
		Tenant string `json:"tenant"`
		Reason string `json:"reason"`
	} `json:"dropped"`
	Runs []struct {
		Tenant      string `json:"tenant"`
		ExecutionID string `json:"execution_id"`
		ErrorReason string `json:"error_reason"`
		ErrorDetail string `json:"error_detail"`
	} `json:"runs"`
}

// triggerCodeSentences gives each set-up and fire-time refusal code of the trigger routes one sentence.
// grant_unavailable never says whether the grant exists, and scope_tenant_unavailable never says which tenant.
var triggerCodeSentences = map[string]string{
	// Set-up codes.
	"not_a_person":             "only a person can own a trigger; an API key or automation cannot set one up",
	"not_owner":                "only the owner can change this trigger",
	"permission_missing":       "you do not have the permission this needs",
	"not_pinned":               "the trigger needs a pinned workflow version",
	"version_not_found":        "the workflow has no such version",
	"version_not_published":    "the version is not published; publish it first with 'cfg workflow publish <name> <version>'",
	"version_not_approved":     "the version is not approved",
	"scope_mode_invalid":       "the scope must be own, clients or a list of tenants",
	"scope_tenants_empty":      "a tenant scope needs at least one tenant",
	"scope_tenants_too_many":   "a tenant scope may name at most " + strconv.Itoa(maxTriggerScopeTenants) + " tenants",
	"scope_tenant_duplicate":   "a tenant scope names the same tenant twice",
	"scope_tenants_unexpected": "a tenant list is only allowed with a tenant scope",
	"scope_root_unsupported":   "a trigger of the root tenant can only run in its own tenant",
	"scope_tenant_unavailable": "one of the named tenants is not available to you",
	"grant_unavailable":        "that automation grant is not available to you",
	"audit_failed":             "the controller could not record the change, so nothing changed; try again",
	"inputs_invalid":           "the pinned version does not take the trigger's stored inputs",
	// Set-up and fire-time.
	"calls_other_workflows": "the pinned version calls other workflows its publication does not bind; a run calls each workflow at the version its publication binds, so publish it again to bind the workflows it calls",
	// Fire-time codes.
	"trigger_not_active":           "the trigger is not active",
	"owner_unknown":                "the trigger has no known owner; claim it with 'cfg workflow trigger claim <id> --version <version>'",
	"no_pinned_version":            "the trigger has no pinned workflow version; claim it or set one with 'cfg workflow trigger set <id> --version <version>'",
	"owner_deleted":                "the owner's account was deleted",
	"owner_disabled":               "the owner's account is disabled",
	"owner_lost_access":            "the owner, an account of the root tenant, may not run in the tenant now (it needs an active access crossing there)",
	"version_not_verified":         "the pinned version, or a workflow it calls at the version its publication binds, no longer verifies, or the workflows it calls nest deeper than 8, call each other in a cycle or bind more than 64 versions in all",
	"authorization_unavailable":    "the controller could not check the authorization, so nothing ran",
	"tenant_unavailable":           "a tenant the trigger runs in is not available",
	"over_limit":                   "the trigger reaches more tenants than allowed",
	"no_target":                    "the trigger's scope reaches no tenant",
	"record_unavailable":           "the controller could not record the run, so nothing ran",
	"owner_access_revoked":         "revoked with its owner's access; a person must claim it to resume it ('cfg workflow trigger claim <id> --version <version>')",
	"TRIGGER_REVOKED":              "this trigger was revoked with its owner's access, so it cannot be enabled; a person must claim it to resume it ('cfg workflow trigger claim <id> --version <version>')",
	"grant_revoked":                "the automation grant the trigger runs as was revoked",
	"grant_expired":                "the automation grant the trigger runs as has expired",
	"outside_grant_reach":          "the trigger's scope reaches beyond what its automation grant allows",
	"event_tenant_outside_scope":   "the event came from a tenant outside the trigger's scope",
	"grant_run_refused":            "the automation grant refused the run",
	"run_now_not_permitted":        "you are not the trigger's owner and may not run its workflow (workflow:execute) in a tenant it runs in",
	"removed_field":                "this request sends a field the controller no longer accepts; update cfg",
	"start_failed":                 "the workflow failed to start",
	"step_not_permitted":           "the pinned version's permission list does not allow one of its steps",
	"step_permissions_unavailable": "the pinned version's permission list could not be read, so nothing ran",
}

// triggerCodeSentence is the sentence of a refusal code, or the controller's text with control
// characters escaped when the code is unknown.
func triggerCodeSentence(code, message string) string {
	if s, ok := triggerCodeSentences[code]; ok {
		return s
	}
	if text := triggerText(message); text != "" {
		return text
	}
	return triggerText(code)
}

// triggerRefusal turns a refused trigger request into the error cfg prints.
func triggerRefusal(action, id string, res *workflowResult) error {
	e := parseWorkflowAPIError(res.status, res.body)
	if _, known := triggerCodeSentences[e.code]; res.status == http.StatusNotFound && id != "" && !known {
		return fmt.Errorf("trigger %q not found", triggerText(id))
	}
	if e.code == "not_owner" {
		// The whole error is the user-facing sentence the operator reads, so it starts as a sentence does.
		return fmt.Errorf("Only the owner can change this trigger. Take it over with: cfg workflow trigger claim %s --version <version>", triggerText(id)) //nolint:staticcheck // ST1005: printed verbatim as a complete sentence, not wrapped
	}
	text := triggerCodeSentence(e.code, e.message)
	if text == "" {
		return fmt.Errorf("%s: controller returned status %d", action, e.status)
	}
	text += triggerRefusalDetail(e.code, e.message)
	if why := publicationMessage(e.publication); why != "" {
		text += ": " + why
	}
	if _, known := triggerCodeSentences[e.code]; known {
		return fmt.Errorf("%s: %s (%s)", action, text, e.code)
	}
	return fmt.Errorf("%s: controller returned status %d: %s", action, e.status, text)
}

// triggerRefusalDetail is what the controller's message adds to the sentence of a code:
// for inputs_invalid the list of refused inputs the operator needs to fix the flags, and
// for version_not_approved the reason (for a script's built-in workflow, the header line
// to add). It is "" for every other code.
func triggerRefusalDetail(code, message string) string {
	switch code {
	case "inputs_invalid":
		if message != "" {
			return ": " + triggerText(message)
		}
	case "version_not_approved":
		if _, reason, ok := strings.Cut(message, ": "); ok && reason != "" {
			return ": " + triggerText(reason)
		}
	}
	return ""
}

// triggerCall sends one trigger request and returns the answer when its status is want.
func triggerCall(cmd *cobra.Command, method, path, action, id string, body []byte, want int) (*workflowResult, error) {
	res, err := workflowRequest(workflowCtx(cmd), method, path, body)
	if err != nil {
		return nil, err
	}
	if res.status != want {
		return nil, triggerRefusal(action, id, res)
	}
	return res, nil
}

// validateTriggerRef refuses a --tenants or --grant value with whitespace or control characters,
// naming the flag and the malformed value.
func validateTriggerRef(flag, v string) error {
	if v == "" {
		return fmt.Errorf("%s must not contain an empty value", flag)
	}
	for _, r := range v {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return fmt.Errorf("%s value %q invalid: must not contain whitespace or control characters", flag, v)
		}
	}
	return nil
}

// validateTriggerIDStrict is validateWorkflowTriggerID plus a refusal of control and format characters.
func validateTriggerIDStrict(id string) error {
	if err := validateWorkflowTriggerID(id); err != nil {
		return err
	}
	for _, r := range id {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return fmt.Errorf("trigger id %q invalid: must not contain control characters", id)
		}
	}
	return nil
}

// triggerOwnPath is the route of one trigger for claim, set and run, with the strict id rule.
func triggerOwnPath(cmd *cobra.Command, id, suffix string) (string, error) {
	if err := validateTriggerIDStrict(id); err != nil {
		return "", err
	}
	path, err := workflowTriggerPath(id, suffix)
	if err != nil {
		return "", err
	}
	tq, err := triggerTenantQuery(cmd)
	if err != nil {
		return "", err
	}
	return withTriggerQuery(path, tq), nil
}

// triggerRunsIn is the RUNS IN text of a scope.
func triggerRunsIn(s *triggerScopeView) string {
	if s == nil || s.Mode == "" {
		return "-"
	}
	if s.Mode == "tenants" {
		return strconv.Itoa(len(s.Tenants)) + " tenants"
	}
	return triggerText(s.Mode)
}

// triggerRunsAs is the RUNS AS text of an authority.
func triggerRunsAs(a *triggerAuthorityView) string {
	switch {
	case a == nil || a.Kind == "":
		return "-"
	case a.Kind == "grant":
		return "grant " + triggerCell(a.GrantID)
	}
	return triggerText(a.Kind)
}

// triggerAttentionText is the ATTENTION text: a comma list, or "-".
func triggerAttentionText(items []string) string {
	if len(items) == 0 {
		return "-"
	}
	parts := make([]string, len(items))
	for i, a := range items {
		parts[i] = triggerText(a)
	}
	return strings.Join(parts, ",")
}

// triggerStoppedText is the sentence of the stopped row of show: the reason, and for a trigger
// revoked with its owner's access who revoked it and when.
func triggerStoppedText(s *triggerStoppedView) string {
	if s.Reason == "owner_access_revoked" && s.By != "" {
		return "revoked with its owner's access by " + triggerText(s.By) + " on " + triggerTime(s.At) +
			"; a person must claim it to resume it ('cfg workflow trigger claim <id> --version <version>')"
	}
	return triggerCodeSentence(s.Reason, "") + " (" + triggerTime(s.At) + ")"
}

// triggerOwnershipRows are the owner, version, scope, authority, attention, status reason and
// stopped rows of show.
func triggerOwnershipRows(t triggerRecord) [][]string {
	scope := triggerRunsIn(t.Scope)
	if t.Scope != nil && len(t.Scope.Tenants) > 0 {
		scope += " (" + triggerAttentionText(t.Scope.Tenants) + ")"
	}
	authority := triggerRunsAs(t.Authority)
	if t.Authority != nil && t.Authority.GrantTenant != "" {
		authority += " (tenant " + triggerText(t.Authority.GrantTenant) + ")"
	}
	rows := [][]string{
		{"owner:", triggerCell(t.Owner)}, {"version:", triggerCell(t.WorkflowVersion)},
		{"runs_in:", scope}, {"runs_as:", authority},
		{"authorized_by:", triggerCell(t.AuthorizedBy)}, {"authorized_at:", triggerTime(t.AuthorizedAt)},
	}
	rows = append(rows, []string{"attention:", triggerListAttention(t)})
	rows = append(rows, triggerStatusReasonRows(t)...)
	if why := publicationMessage(t.PinnedPublication); why != "" {
		rows = append(rows, []string{"pinned_publication:", why})
	}
	if s := t.Stopped; s != nil {
		rows = append(rows, []string{"stopped:", triggerStoppedText(s)})
	} else {
		rows = append(rows, []string{"stopped:", "-"})
	}
	return append(rows, triggerLastFireRows(t.LastFire)...)
}

// triggerRunResult is the text of one run of the last fire: its execution, or why it did
// not start, the controller's detail and the refused execution when there is one.
func triggerRunResult(executionID, reason, detail string) string {
	if reason == "" {
		return "execution " + triggerCell(executionID)
	}
	result := "failed: " + triggerCodeSentence(reason, "")
	if detail != "" {
		result += ": " + triggerText(cutText(detail, maxWorkflowErrorText))
	}
	if executionID != "" {
		result += " (execution " + triggerText(executionID) + ")"
	}
	return result
}

// triggerLastFireRows are the last fire rows of show.
func triggerLastFireRows(f *triggerLastFireView) [][]string {
	if f == nil {
		return [][]string{{"last_fire:", "-"}}
	}
	line := triggerTime(f.At) + " " + triggerCell(f.Outcome)
	if f.Reason != "" {
		line += ": " + triggerCodeSentence(f.Reason, "")
	}
	rows := [][]string{{"last_fire:", line}}
	if why := publicationMessage(f.Publication); why != "" {
		rows = append(rows, []string{"  publication:", why})
	}
	if f.Since != nil {
		rows = append(rows, []string{"  since:", triggerTime(f.Since)})
	}
	for _, r := range f.Runs {
		rows = append(rows, []string{"  run:", triggerCell(r.Tenant) + " " + triggerRunResult(r.ExecutionID, r.ErrorReason, r.ErrorDetail)})
	}
	for _, d := range f.Dropped {
		rows = append(rows, []string{"  dropped:", triggerCell(d.Tenant) + " " + triggerCodeSentence(d.Reason, "")})
	}
	if f.FanoutID != "" {
		id := triggerText(f.FanoutID)
		rows = append(rows, []string{"  fanout:", id + " (cfg workflow fanout-status " + id + ")"})
	}
	return rows
}

// validateTriggerAttention refuses an --attention value the controller does not take.
func validateTriggerAttention(v string) error {
	for _, ok := range triggerAttentionValues {
		if v == ok {
			return nil
		}
	}
	return fmt.Errorf("--attention %q invalid: must be one of %s", v, strings.Join(triggerAttentionValues, ", "))
}

var workflowTriggerClaimCmd = &cobra.Command{
	Use:   "claim <id> --version <MAJOR.MINOR.PATCH>",
	Short: "Become the owner of a workflow trigger and pin its version",
	Long: `Become the owner of a trigger and pin the workflow version it runs. A trigger with no owner or no
pinned version does not fire; claiming it makes it fire again, and a trigger the controller had stopped
becomes active again.

Without --scope, --tenants or --grant the trigger runs in your own tenant, on your authority as its owner. --scope
clients runs it in your client tenants; --tenants a,b runs it in exactly those tenants (at most 200);
--grant has a named automation grant authorize the start instead of your own access.

A trigger decides who may start which workflow version where. What a run may do comes from the
permission list of the workflow version it runs ('cfg workflow permissions'), not from the trigger.

The controller asks for a presence tap for this action, and cfg answers the challenge through its normal
step-up path.

Examples:
  cfg workflow trigger claim nightly-backup --version 1.2.0
  cfg workflow trigger claim nightly-backup --version 1.2.0 --tenants client-1,client-2 --grant grant-7`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowTriggerClaim,
}

var workflowTriggerSetCmd = &cobra.Command{
	Use:   "set <id>",
	Short: "Change the pinned version, scope or authority of a trigger you own, or turn its schedule on or off",
	Long: `Change the pinned version, the scope or the authority of a trigger you own, or turn its schedule on or
off with --schedule-enabled (a trigger whose schedule is off stays active and starts no run at its times). cfg reads the trigger,
changes only what the flags name and writes the whole trigger back; every other field is kept as the
controller returned it, so a change someone else made between the read and the write (its status
included) is overwritten. The controller re-checks owner, version, scope and grant on every write and
every time the trigger fires.
Only the owner can change a trigger; anyone else takes it over with 'cfg workflow trigger claim'.

What a run may do comes from the permission list of the workflow version it runs ('cfg workflow
permissions'), not from the trigger.

The controller asks for a presence tap for this action, and cfg answers the challenge through its normal
step-up path.

Examples:
  cfg workflow trigger set nightly-backup --version 1.3.0
  cfg workflow trigger set nightly-backup --scope clients --owner-authority
  cfg workflow trigger set nightly-backup --schedule-enabled=true`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowTriggerSet,
}

var workflowTriggerRunCmd = &cobra.Command{
	Use:   "run <id>",
	Short: "Run a workflow trigger now",
	Long: `Fire a trigger now. The run starts at once and its origin is the trigger: the trigger's owner or
the grant it is bound to authorizes the start, not you. The controller applies the same check it
applies every time the trigger fires (owner, pinned version, scope and authority) and refuses with a
reason when the check fails. If you are not the trigger's owner you must also be allowed to run the
workflow (workflow:execute) in every tenant the trigger runs in.

The controller asks a person for a presence tap for this action, and cfg answers the challenge through its
normal step-up path.

Example:
  cfg workflow trigger run nightly-backup`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowTriggerRun,
}

func init() {
	workflowTriggerListCmd.Flags().StringVar(&workflowTriggerAttention, "attention", "",
		"Only triggers that need attention: owner_unknown, not_pinned, stopped, schedule_off, cannot_run or any")
	for _, c := range []*cobra.Command{workflowTriggerClaimCmd, workflowTriggerSetCmd, workflowTriggerRunCmd} {
		addWorkflowTriggerConnectionFlags(c)
		addWorkflowTriggerTenantFlag(c)
		workflowTriggerCmd.AddCommand(c)
	}
	for _, c := range []*cobra.Command{workflowTriggerClaimCmd, workflowTriggerSetCmd} {
		f := c.Flags()
		f.StringVar(&workflowTriggerOwnVersion, "version", "", "Workflow version to pin, MAJOR.MINOR.PATCH")
		f.StringVar(&workflowTriggerOwnScope, "scope", "", "Where the trigger runs: own or clients")
		f.StringSliceVar(&workflowTriggerOwnTenants, "tenants", nil, "Run in exactly these tenants (comma list, at most 200)")
		f.StringVar(&workflowTriggerOwnGrant, "grant", "", "Have this automation grant authorize the start instead of the owner")
		c.MarkFlagsMutuallyExclusive("scope", "tenants")
	}
	_ = workflowTriggerClaimCmd.MarkFlagRequired("version")
	workflowTriggerSetCmd.Flags().BoolVar(&workflowTriggerOwnOwnerAuthority, "owner-authority", false, "Have the owner authorize the start, not a grant")
	workflowTriggerSetCmd.Flags().BoolVar(&workflowTriggerOwnScheduleOn, "schedule-enabled", false, "Turn the schedule on (true) or off (false); the trigger's status stays as it is")
	workflowTriggerSetCmd.MarkFlagsMutuallyExclusive("grant", "owner-authority")
}

// triggerScopeFromFlags is the scope the --scope and --tenants flags name, or nil when neither was given.
func triggerScopeFromFlags(cmd *cobra.Command) (*triggerScopeView, error) {
	if cmd.Flags().Changed("tenants") {
		if len(workflowTriggerOwnTenants) == 0 {
			return nil, fmt.Errorf("--tenants needs at least one tenant")
		}
		if len(workflowTriggerOwnTenants) > maxTriggerScopeTenants {
			return nil, fmt.Errorf("--tenants names %d tenants; at most %d are allowed", len(workflowTriggerOwnTenants), maxTriggerScopeTenants)
		}
		seen := make(map[string]bool, len(workflowTriggerOwnTenants))
		for _, tn := range workflowTriggerOwnTenants {
			if err := validateTriggerRef("--tenants", tn); err != nil {
				return nil, err
			}
			if seen[tn] {
				return nil, fmt.Errorf("--tenants names %q twice", tn)
			}
			seen[tn] = true
		}
		return &triggerScopeView{Mode: "tenants", Tenants: workflowTriggerOwnTenants}, nil
	}
	if !cmd.Flags().Changed("scope") {
		return nil, nil
	}
	if workflowTriggerOwnScope != "own" && workflowTriggerOwnScope != "clients" {
		return nil, fmt.Errorf("--scope %q invalid: must be own or clients (use --tenants for a list)", workflowTriggerOwnScope)
	}
	return &triggerScopeView{Mode: workflowTriggerOwnScope}, nil
}

// validateTriggerVersion refuses a version that is not MAJOR.MINOR.PATCH.
func validateTriggerVersion(v string) error {
	if !workflowShareVersionRE.MatchString(v) {
		return fmt.Errorf("workflow version %q invalid: must be MAJOR.MINOR.PATCH, digits only, no leading zeros, no pre-release or build suffix", v)
	}
	return nil
}

// triggerClaimBody is the body of the claim route.
type triggerClaimBody struct {
	WorkflowVersion string                `json:"workflow_version"`
	Scope           *triggerScopeView     `json:"scope,omitempty"`
	Authority       *triggerAuthorityView `json:"authority,omitempty"`
}

func runWorkflowTriggerClaim(cmd *cobra.Command, args []string) error {
	id := args[0]
	path, err := triggerOwnPath(cmd, id, "/claim")
	if err != nil {
		return err
	}
	if err := validateTriggerVersion(workflowTriggerOwnVersion); err != nil {
		return err
	}
	scope, err := triggerScopeFromFlags(cmd)
	if err != nil {
		return err
	}
	body := triggerClaimBody{WorkflowVersion: workflowTriggerOwnVersion, Scope: scope}
	if cmd.Flags().Changed("grant") {
		if err := validateTriggerRef("--grant", workflowTriggerOwnGrant); err != nil {
			return err
		}
		body.Authority = &triggerAuthorityView{Kind: "grant", GrantID: workflowTriggerOwnGrant}
	}
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("failed to encode claim request: %w", err)
	}
	res, err := triggerCall(cmd, http.MethodPost, path, "claim trigger", id, data, http.StatusOK)
	if err != nil {
		return err
	}
	return writeTriggerOwnership(cmd, res.body, "Trigger claimed")
}

// writeTriggerOwnership prints the trigger a claim or set answered with, or its JSON with --output json.
func writeTriggerOwnership(cmd *cobra.Command, body []byte, title string) error {
	var t triggerRecord
	if err := json.Unmarshal(body, &t); err != nil || t.ID == "" {
		return fmt.Errorf("the controller's answer carries no trigger id; check the trigger with 'cfg workflow trigger show'")
	}
	if automationJSON() {
		return printAutomationJSON(cmd, body)
	}
	if err := writeTriggerLine(cmd.OutOrStdout(), "%s", title); err != nil {
		return err
	}
	rows := [][]string{
		{"id:", triggerCell(t.ID)}, {"owner:", triggerCell(t.Owner)}, {"version:", triggerCell(t.WorkflowVersion)},
		{"runs_in:", triggerRunsIn(t.Scope)}, {"runs_as:", triggerRunsAs(t.Authority)}, {"status:", triggerCell(t.Status)},
	}
	return writeTriggerRows(cmd.OutOrStdout(), append(rows, triggerStatusReasonRows(t)...))
}

// triggerStatusReasonRows is the row that says why a trigger cannot run, or why
// its schedule is stopped; none when the controller gave no reason.
func triggerStatusReasonRows(t triggerRecord) [][]string {
	if t.StatusReason == "" {
		return nil
	}
	return [][]string{{"status_reason:", triggerText(cutText(t.StatusReason, maxWorkflowErrorText))}}
}

// triggerSetChanges is the fields set changes, encoded, keyed by their JSON name.
func triggerSetChanges(cmd *cobra.Command) (map[string]any, error) {
	changes := map[string]any{}
	if cmd.Flags().Changed("version") {
		if err := validateTriggerVersion(workflowTriggerOwnVersion); err != nil {
			return nil, err
		}
		changes["workflow_version"] = workflowTriggerOwnVersion
	}
	scope, err := triggerScopeFromFlags(cmd)
	if err != nil {
		return nil, err
	}
	if scope != nil {
		changes["scope"] = scope
	}
	if err := triggerAuthorityChanges(cmd, changes); err != nil {
		return nil, err
	}
	if cmd.Flags().Changed("schedule-enabled") {
		changes["schedule"] = triggerScheduleSwitch(workflowTriggerOwnScheduleOn)
	}
	if len(changes) == 0 {
		return nil, fmt.Errorf("nothing to change: give at least one of --version, --scope, --tenants, --grant, --owner-authority or --schedule-enabled")
	}
	return changes, nil
}

// triggerAuthorityChanges adds the authority change the flags name.
func triggerAuthorityChanges(cmd *cobra.Command, changes map[string]any) error {
	switch {
	case cmd.Flags().Changed("grant"):
		if err := validateTriggerRef("--grant", workflowTriggerOwnGrant); err != nil {
			return err
		}
		changes["authority"] = triggerAuthorityView{Kind: "grant", GrantID: workflowTriggerOwnGrant}
	case workflowTriggerOwnOwnerAuthority:
		changes["authority"] = triggerAuthorityView{Kind: "owner"}
	}
	return nil
}

// encodeTriggerFields encodes fields without HTML escaping, so a fetched value goes back as it came.
func encodeTriggerFields(fields map[string]json.RawMessage) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(fields); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// triggerScheduleSwitch is the change that turns the schedule of a trigger on or off and keeps the rest
// of the schedule.
type triggerScheduleSwitch bool

// encodeTriggerChange is the new value of a field whose fetched value is stored.
func encodeTriggerChange(stored json.RawMessage, change any) (json.RawMessage, error) {
	on, ok := change.(triggerScheduleSwitch)
	if !ok {
		return json.Marshal(change)
	}
	var schedule map[string]json.RawMessage
	if err := json.Unmarshal(stored, &schedule); err != nil || schedule == nil {
		return nil, fmt.Errorf("the trigger has no schedule")
	}
	schedule["enabled"] = json.RawMessage(strconv.FormatBool(bool(on)))
	return encodeTriggerFields(schedule)
}

// applyTriggerChanges replaces the changed fields in the fetched trigger and returns the PUT body; every
// other field, including those the CLI does not know, goes back as the controller returned it.
func applyTriggerChanges(id string, fetched []byte, changes map[string]any) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(fetched, &fields); err != nil {
		return nil, fmt.Errorf("failed to parse trigger")
	}
	var gotID string
	if err := json.Unmarshal(fields["id"], &gotID); err != nil || gotID != id {
		return nil, fmt.Errorf("controller did not return trigger %q", triggerText(id))
	}
	// A controller of an earlier release may still return the removed setup_grant field;
	// the current controller refuses a body that sends it, so it never goes back.
	delete(fields, "setup_grant")
	for k, v := range changes {
		raw, err := encodeTriggerChange(fields[k], v)
		if err != nil {
			return nil, fmt.Errorf("failed to change %s: %w", k, err)
		}
		fields[k] = raw
	}
	body, err := encodeTriggerFields(fields)
	if err != nil {
		return nil, fmt.Errorf("failed to encode trigger: %w", err)
	}
	return body, nil
}

func runWorkflowTriggerSet(cmd *cobra.Command, args []string) error {
	id := args[0]
	path, err := triggerOwnPath(cmd, id, "")
	if err != nil {
		return err
	}
	changes, err := triggerSetChanges(cmd)
	if err != nil {
		return err
	}
	res, err := triggerCall(cmd, http.MethodGet, path, "read trigger", id, nil, http.StatusOK)
	if err != nil {
		return err
	}
	body, err := applyTriggerChanges(id, res.body, changes)
	if err != nil {
		return err
	}
	res, err = triggerCall(cmd, http.MethodPut, path, "change trigger", id, body, http.StatusOK)
	if err != nil {
		return err
	}
	return writeTriggerOwnership(cmd, res.body, "Trigger changed")
}

func runWorkflowTriggerRun(cmd *cobra.Command, args []string) error {
	id := args[0]
	path, err := triggerOwnPath(cmd, id, "/execute")
	if err != nil {
		return err
	}
	res, err := workflowRequest(workflowCtx(cmd), http.MethodPost, path, nil)
	if err != nil {
		return err
	}
	if res.status != http.StatusOK && res.status != http.StatusAccepted {
		return triggerRefusal("run trigger", id, res)
	}
	if automationJSON() {
		return printAutomationJSON(cmd, res.body)
	}
	// The controller answers with the trigger execution it recorded: its own id and the
	// id of the workflow execution the fire started (the first one, when the trigger
	// runs in several tenants; show lists every run of the last fire).
	var out struct {
		WorkflowExecutionID string `json:"workflow_execution_id"`
		Status              string `json:"status"`
	}
	_ = json.Unmarshal(res.body, &out) // the run started; the id is printed when the answer carries it
	execution := "-"
	if out.WorkflowExecutionID != "" {
		execution = triggerText(out.WorkflowExecutionID)
	}
	if err := writeTriggerLine(cmd.OutOrStdout(), "Trigger %s fired (workflow execution: %s) (started by the trigger)", triggerText(id), execution); err != nil {
		return err
	}
	return writeTriggerLine(cmd.OutOrStdout(), "Every run of this fire: cfg workflow trigger show %s", triggerText(id))
}
