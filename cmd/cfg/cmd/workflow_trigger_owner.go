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
var triggerAttentionValues = []string{"owner_unknown", "not_pinned", "stopped", "any"}

var (
	// workflowTriggerAttention is the --attention flag of cfg workflow trigger list.
	workflowTriggerAttention string
	// workflowTriggerOwn* are the flags of claim and set.
	workflowTriggerOwnVersion        string
	workflowTriggerOwnScope          string
	workflowTriggerOwnTenants        []string
	workflowTriggerOwnGrant          string
	workflowTriggerOwnOwnerAuthority bool
	workflowTriggerOwnGrantPerms     []string
	workflowTriggerOwnClearGrant     bool
)

// maxTriggerSetupGrantPermissions is the most permissions a set-up grant may name.
const maxTriggerSetupGrantPermissions = 32

// triggerSetupGrantHelp is what --grant-permission does, for the claim and set help text.
const triggerSetupGrantHelp = "A set-up grant is the permissions you choose for scripts this schedule or trigger starts to call the API through the steward relay, only in the run's tenant and only while that run lasts. The grant is stored, checked and audited now, but script runs do not receive this access yet. Permissions that need a presence tap are not allowed, and neither are config push, service control, terminal, or creating keys and grants; you can only name permissions you hold."

// triggerSetupGrantView is the set-up grant of a trigger: the permissions chosen for its scripts,
// who set them and when (the controller stamps the last two).
type triggerSetupGrantView struct {
	Permissions []string   `json:"permissions"`
	SetBy       string     `json:"set_by,omitempty"`
	SetAt       *time.Time `json:"set_at,omitempty"`
}

// triggerScopeView is the scope of a trigger: the tenants it runs in.
type triggerScopeView struct {
	Mode    string   `json:"mode"`
	Tenants []string `json:"tenants,omitempty"`
}

// triggerAuthorityView is whose authority a trigger runs with.
type triggerAuthorityView struct {
	Kind        string `json:"kind"`
	GrantID     string `json:"grant_id,omitempty"`
	GrantTenant string `json:"grant_tenant,omitempty"`
}

// triggerStoppedView says why and when the controller stopped a trigger.
type triggerStoppedView struct {
	Reason string     `json:"reason"`
	At     *time.Time `json:"at"`
}

// triggerLastFireView is the outcome of the last time a trigger fired.
type triggerLastFireView struct {
	At           *time.Time `json:"at"`
	Outcome      string     `json:"outcome"`
	Reason       string     `json:"reason"`
	Since        *time.Time `json:"since"`
	Targets      []string   `json:"targets"`
	ExecutionIDs []string   `json:"execution_ids"`
	FanoutID     string     `json:"fanout_id"`
	Dropped      []struct {
		Tenant string `json:"tenant"`
		Reason string `json:"reason"`
	} `json:"dropped"`
	Runs []struct {
		Tenant      string `json:"tenant"`
		ExecutionID string `json:"execution_id"`
		ErrorReason string `json:"error_reason"`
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
	// Set-up grant codes.
	"setup_grant_too_many":             "a set-up grant may name at most " + strconv.Itoa(maxTriggerSetupGrantPermissions) + " permissions",
	"setup_grant_permission_invalid":   "one of the --grant-permission values is not a valid permission id",
	"setup_grant_with_grant_authority": "a trigger that runs as an automation grant cannot also have a set-up grant; use --owner-authority or --clear-grant",
	"setup_grant_unknown_permission":   "one of the --grant-permission values is not a permission that exists",
	"setup_grant_never_list":           "one of the permissions can never be in a set-up grant (config push, service control, terminal, or creating keys and grants)",
	"setup_grant_needs_presence":       "one of the permissions needs a presence tap each time, so a set-up grant cannot hold it",
	"setup_grant_permission_held":      "a set-up grant can only name permissions you hold yourself",
	"setup_grant_permission_missing":   "you do not have the permission needed to set a set-up grant",
	"setup_grant_unavailable":          "the set-up grant could not be checked right now, so nothing changed; try again",
	"setup_grant_owner_only":           "this trigger has a set-up grant, so only its owner can run it now",
	// Fire-time codes.
	"trigger_not_active":          "the trigger is not active",
	"owner_unknown":               "the trigger has no known owner; claim it with 'cfg workflow trigger claim <id> --version <version>'",
	"no_pinned_version":           "the trigger has no pinned workflow version; claim it or set one with 'cfg workflow trigger set <id> --version <version>'",
	"owner_deleted":               "the owner's account was deleted",
	"owner_disabled":              "the owner's account is disabled",
	"owner_lost_access":           "the owner no longer has access to run this workflow",
	"version_not_verified":        "the pinned version no longer verifies",
	"authorization_unavailable":   "the controller could not check the authorization, so nothing ran",
	"tenant_unavailable":          "a tenant the trigger runs in is not available",
	"over_limit":                  "the trigger reaches more tenants than allowed",
	"no_target":                   "the trigger's scope reaches no tenant",
	"record_unavailable":          "the controller could not record the run, so nothing ran",
	"grant_revoked":               "the automation grant the trigger runs as was revoked",
	"grant_expired":               "the automation grant the trigger runs as has expired",
	"outside_grant_reach":         "the trigger's scope reaches beyond what its automation grant allows",
	"event_tenant_outside_scope":  "the event came from a tenant outside the trigger's scope",
	"grant_run_refused":           "the automation grant refused the run",
	"setup_grant_permission_lost": "the owner no longer holds a permission of the set-up grant in a tenant the trigger runs in",
	"setup_grant_not_allowed":     "the controller no longer allows a permission of the set-up grant in a tenant the trigger runs in",
	"start_failed":                "the workflow failed to start",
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
	if _, known := triggerCodeSentences[e.code]; known {
		return fmt.Errorf("%s: %s (%s)", action, text, e.code)
	}
	return fmt.Errorf("%s: controller returned status %d: %s", action, e.status, text)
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

// triggerOwnershipRows are the owner, version, scope, authority, attention and stopped rows of show.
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
	rows = append(rows, triggerSetupGrantRows(t.SetupGrant)...)
	rows = append(rows, []string{"attention:", triggerAttentionText(t.Attention)})
	if s := t.Stopped; s != nil {
		rows = append(rows, []string{"stopped:", triggerCodeSentence(s.Reason, "") + " (" + triggerTime(s.At) + ")"})
	} else {
		rows = append(rows, []string{"stopped:", "-"})
	}
	return append(rows, triggerLastFireRows(t.LastFire)...)
}

// setupGrantPerms is the permissions of a set-up grant, nil for none.
func setupGrantPerms(g *triggerSetupGrantView) []string {
	if g == nil {
		return nil
	}
	return g.Permissions
}

// triggerSetupGrantCount is the SETUP GRANT column: the number of permissions, or "-" for none.
func triggerSetupGrantCount(g *triggerSetupGrantView) string {
	if g == nil || len(g.Permissions) == 0 {
		return "-"
	}
	return strconv.Itoa(len(g.Permissions))
}

// triggerSetupGrantRows are the set-up grant rows of show: the permissions, who set them and when.
func triggerSetupGrantRows(g *triggerSetupGrantView) [][]string {
	if g == nil || len(g.Permissions) == 0 {
		return [][]string{{"setup_grant:", "-"}}
	}
	return [][]string{
		{"setup_grant:", triggerAttentionText(g.Permissions)},
		{"setup_grant_set_by:", triggerCell(g.SetBy)},
		{"setup_grant_set_at:", triggerTime(g.SetAt)},
	}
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
	if f.Since != nil {
		rows = append(rows, []string{"  since:", triggerTime(f.Since)})
	}
	for _, r := range f.Runs {
		result := "execution " + triggerCell(r.ExecutionID)
		if r.ErrorReason != "" {
			result = "failed: " + triggerCodeSentence(r.ErrorReason, "")
		}
		rows = append(rows, []string{"  run:", triggerCell(r.Tenant) + " " + result})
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

Without --scope, --tenants or --grant the trigger runs in your own tenant with your authority. --scope
clients runs it in your client tenants; --tenants a,b runs it in exactly those tenants (at most 200);
--grant runs it with a named automation grant instead of your own authority.

--grant-permission <id> (repeat it, at most 32) stores a set-up grant on the trigger. ` + triggerSetupGrantHelp + `
A claim starts with no set-up grant unless you name permissions; it is never carried over from the previous
owner. A trigger bound to a named automation grant (--grant) cannot also have a set-up grant.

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
	Short: "Change the pinned version, scope or authority of a trigger you own",
	Long: `Change the pinned version, the scope or the authority of a trigger you own. cfg reads the trigger,
changes only what the flags name and writes the whole trigger back; every other field is kept as the
controller returned it, so a change someone else made between the read and the write (its status
included) is overwritten. The controller re-checks owner, version, scope and grant on every write and
every time the trigger fires.
Only the owner can change a trigger; anyone else takes it over with 'cfg workflow trigger claim'.

--grant-permission <id> (repeat it, at most 32) replaces the trigger's set-up grant with the
permissions named; --clear-grant removes it; with neither the current set-up grant is kept.
` + triggerSetupGrantHelp + ` A trigger bound to a named
automation grant (--grant) cannot also have a set-up grant: clear it first or use --owner-authority.

The controller asks for a presence tap for this action, and cfg answers the challenge through its normal
step-up path.

Examples:
  cfg workflow trigger set nightly-backup --version 1.3.0
  cfg workflow trigger set nightly-backup --scope clients --owner-authority`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowTriggerSet,
}

var workflowTriggerRunCmd = &cobra.Command{
	Use:   "run <id>",
	Short: "Run a workflow trigger now",
	Long: `Fire a trigger now. The run starts at once, on the authority of the trigger's owner or of the grant
it is bound to, not on yours. The controller applies the same check it applies every time the trigger
fires (owner, pinned version, scope and authority) and refuses with a reason when the check fails.

The controller asks a person for a presence tap for this action, and cfg answers the challenge through its
normal step-up path.

Example:
  cfg workflow trigger run nightly-backup`,
	Args: cobra.ExactArgs(1),
	RunE: runWorkflowTriggerRun,
}

func init() {
	workflowTriggerListCmd.Flags().StringVar(&workflowTriggerAttention, "attention", "",
		"Only triggers that need attention: owner_unknown, not_pinned, stopped or any")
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
		f.StringVar(&workflowTriggerOwnGrant, "grant", "", "Run with this automation grant instead of the owner's authority")
		c.MarkFlagsMutuallyExclusive("scope", "tenants")
		f.StringArrayVar(&workflowTriggerOwnGrantPerms, "grant-permission", nil,
			"Set-up grant permission id (stored and checked; script runs do not use it yet; repeat for more, at most 32)")
	}
	_ = workflowTriggerClaimCmd.MarkFlagRequired("version")
	workflowTriggerSetCmd.Flags().BoolVar(&workflowTriggerOwnOwnerAuthority, "owner-authority", false, "Run with the owner's own authority")
	workflowTriggerSetCmd.MarkFlagsMutuallyExclusive("grant", "owner-authority")
	workflowTriggerSetCmd.Flags().BoolVar(&workflowTriggerOwnClearGrant, "clear-grant", false, "Remove the set-up grant of the trigger")
	workflowTriggerSetCmd.MarkFlagsMutuallyExclusive("grant-permission", "clear-grant")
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

// triggerSetupGrantFromFlags is the set-up grant the --grant-permission flags name, or nil when
// none was given. Each id must be non-empty and free of whitespace and control characters, listed once.
func triggerSetupGrantFromFlags(cmd *cobra.Command) (*triggerSetupGrantView, error) {
	if !cmd.Flags().Changed("grant-permission") {
		return nil, nil
	}
	perms := workflowTriggerOwnGrantPerms
	if len(perms) > maxTriggerSetupGrantPermissions {
		return nil, fmt.Errorf("--grant-permission names %d permissions; at most %d are allowed", len(perms), maxTriggerSetupGrantPermissions)
	}
	seen := make(map[string]bool, len(perms))
	for _, p := range perms {
		if err := validateTriggerRef("--grant-permission", p); err != nil {
			return nil, err
		}
		if seen[p] {
			return nil, fmt.Errorf("--grant-permission names %q twice", p)
		}
		seen[p] = true
	}
	return &triggerSetupGrantView{Permissions: append([]string(nil), perms...)}, nil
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
	WorkflowVersion string                 `json:"workflow_version"`
	Scope           *triggerScopeView      `json:"scope,omitempty"`
	Authority       *triggerAuthorityView  `json:"authority,omitempty"`
	SetupGrant      *triggerSetupGrantView `json:"setup_grant,omitempty"`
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
	if body.SetupGrant, err = triggerSetupGrantFromFlags(cmd); err != nil {
		return err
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
	return writeTriggerRows(cmd.OutOrStdout(), [][]string{
		{"id:", triggerCell(t.ID)}, {"owner:", triggerCell(t.Owner)}, {"version:", triggerCell(t.WorkflowVersion)},
		{"runs_in:", triggerRunsIn(t.Scope)}, {"runs_as:", triggerRunsAs(t.Authority)}, {"status:", triggerCell(t.Status)},
		{"setup_grant:", triggerAttentionText(setupGrantPerms(t.SetupGrant))},
	})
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
	if err := triggerAuthorityAndGrantChanges(cmd, changes); err != nil {
		return nil, err
	}
	if len(changes) == 0 {
		return nil, fmt.Errorf("nothing to change: give at least one of --version, --scope, --tenants, --grant, --owner-authority, --grant-permission or --clear-grant")
	}
	return changes, nil
}

// triggerAuthorityAndGrantChanges adds the authority and set-up grant changes the flags name.
func triggerAuthorityAndGrantChanges(cmd *cobra.Command, changes map[string]any) error {
	switch {
	case cmd.Flags().Changed("grant"):
		if err := validateTriggerRef("--grant", workflowTriggerOwnGrant); err != nil {
			return err
		}
		changes["authority"] = triggerAuthorityView{Kind: "grant", GrantID: workflowTriggerOwnGrant}
	case workflowTriggerOwnOwnerAuthority:
		changes["authority"] = triggerAuthorityView{Kind: "owner"}
	}
	grant, err := triggerSetupGrantFromFlags(cmd)
	if err != nil {
		return err
	}
	switch {
	case grant != nil:
		changes["setup_grant"] = grant
	case workflowTriggerOwnClearGrant:
		changes["setup_grant"] = nil // removed from the written trigger, see applyTriggerChanges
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

// keepSetupGrantPermissions reduces the fetched setup_grant to its permissions: a write without
// setup_grant removes the grant, so the current permissions must go back, and the controller stamps
// set_by and set_at itself.
func keepSetupGrantPermissions(fields map[string]json.RawMessage) error {
	raw, ok := fields["setup_grant"]
	if !ok || string(raw) == "null" {
		delete(fields, "setup_grant")
		return nil
	}
	var g struct {
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return fmt.Errorf("failed to parse the trigger's set-up grant")
	}
	if len(g.Permissions) == 0 {
		delete(fields, "setup_grant")
		return nil
	}
	kept, err := json.Marshal(triggerSetupGrantView{Permissions: g.Permissions})
	if err != nil {
		return fmt.Errorf("failed to encode the trigger's set-up grant: %w", err)
	}
	fields["setup_grant"] = kept
	return nil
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
	if err := keepSetupGrantPermissions(fields); err != nil {
		return nil, err
	}
	for k, v := range changes {
		if v == nil {
			delete(fields, k)
			continue
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("failed to encode %s: %w", k, err)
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
	if err := writeTriggerLine(cmd.OutOrStdout(), "Trigger %s fired (workflow execution: %s) (runs on the trigger's authority)", triggerText(id), execution); err != nil {
		return err
	}
	return writeTriggerLine(cmd.OutOrStdout(), "Every run of this fire: cfg workflow trigger show %s", triggerText(id))
}
