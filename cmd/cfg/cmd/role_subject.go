// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// The roles of an account (Epic #6490): cfg role assign, cfg role revoke and cfg role
// assigned. They call the RBAC subject routes with the account's ID as the subject, as
// the web console does. A role revoke offers the same choice as the web console and
// REST: also revoke the schedules, triggers and workflow publications the person set up
// (--revoke-set-up, ?revoke_set_up=true).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

var (
	// roleSubjectAccount is --account of cfg role assign, revoke and assigned.
	roleSubjectAccount string
	// roleSubjectJustification is --justification of cfg role assign and revoke.
	roleSubjectJustification string
	// roleSubjectRevokeSetUp is --revoke-set-up of cfg role revoke.
	roleSubjectRevokeSetUp bool
)

// justificationHeader is the header the controller reads a role change's justification from.
const justificationHeader = "X-Justification"

// roleKeepsSetUpLine is what cfg role revoke says when --revoke-set-up was not given.
const roleKeepsSetUpLine = "The schedules and triggers this person set up keep running under them and the workflow " +
	"versions they published keep verifying; to revoke them: cfg account revoke-set-up %s"

// roleAssignCmd implements cfg role assign <role-id> --account <username> --justification <text>.
var roleAssignCmd = &cobra.Command{
	Use:   "assign <role-id>",
	Short: "Assign an RBAC role to an account",
	Long: `Assign the RBAC role <role-id> to the account --account
(POST /api/v1/rbac/subjects/{account-id}/roles, which needs rbac:assign-role). cfg first
looks the account up by username (GET /api/v1/accounts/{username}, which needs account:get)
and reads its roles (which needs rbac:list-subject-roles), and refuses, with nothing
assigned, when the account already holds the role.

--justification is required (10 to 1000 plain-text characters) and is sent as
X-Justification. cfg refuses a missing or unusable justification before anything is sent.
Assigning a role takes a presence tap: cfg shows where to approve it, as it does for
'cfg account create'.

A role is assigned to accounts of its own tenant. The controller refuses a system role, a
role outside the tenants you can reach and a role of another tenant than the account's. A role
grants an account no permission; those come from the account's permission list.

Examples:
  cfg role assign 6f1c2d9e-role --account alice --justification "on-call rotation, ticket OPS-123"
  cfg role assign 6f1c2d9e-role --account alice --justification "on-call rotation, ticket OPS-123" --output json`,
	Args: cobra.ExactArgs(1),
	RunE: runRoleAssign,
}

// roleRevokeCmd implements cfg role revoke <role-id> --account <username> --justification <text>.
var roleRevokeCmd = &cobra.Command{
	Use:   "revoke <role-id>",
	Short: "Revoke an RBAC role from an account",
	Long: `Revoke the RBAC role <role-id> from the account --account
(DELETE /api/v1/rbac/subjects/{account-id}/roles/{role-id}, which needs rbac:revoke-role).
cfg first looks the account up by username (GET /api/v1/accounts/{username}, which needs
account:get) and reads its roles (which needs rbac:list-subject-roles), and refuses, with
nothing revoked, when the role is not assigned to it.

--justification is required (10 to 1000 plain-text characters) and is sent as
X-Justification. cfg refuses a missing or unusable justification before anything is sent.

Without --revoke-set-up the schedules and triggers the person set up keep running under
them, and the workflow versions they published keep verifying; cfg says so and names
'cfg account revoke-set-up <username>', which revokes them later. With --revoke-set-up they
are revoked once the role is revoked: each trigger stops, cannot be enabled again and runs
only after a person claims it, and each published version stops verifying until a person who
may publish publishes it again. --revoke-set-up needs account:update as well as
rbac:revoke-role; without it the controller refuses the whole request and revokes nothing.
The exit status is non-zero when the revocation is incomplete or the controller does not
confirm it; retry it with 'cfg account revoke-set-up <username>'. See what is covered with
'cfg account set-up <username>'.

Examples:
  cfg role revoke 6f1c2d9e-role --account alice --justification "left the on-call rotation"
  cfg role revoke 6f1c2d9e-role --account alice --justification "left the company" --revoke-set-up
  cfg role revoke 6f1c2d9e-role --account alice --justification "left the company" --revoke-set-up --output json`,
	Args: cobra.ExactArgs(1),
	RunE: runRoleRevoke,
}

// roleAssignedCmd implements cfg role assigned --account <username>.
var roleAssignedCmd = &cobra.Command{
	Use:   "assigned",
	Short: "List the RBAC roles assigned to an account",
	Long: `List the RBAC roles assigned to the account --account: ID, NAME, TENANT, QUERY SET,
LIMIT/MIN (questions one holder may ask in a minute) and DESCRIPTION
(GET /api/v1/rbac/subjects/{account-id}/roles, which needs rbac:list-subject-roles). cfg
first looks the account up by username (GET /api/v1/accounts/{username}), which needs
account:get. The ID is what 'cfg role revoke' takes. When the account has an own query set
('cfg account set-query-set'), a line after the list names it: it decides alone, in place of
the sets of the roles. --output json prints the controller's response about the roles
unchanged; 'cfg account show-query-set' reads the own set.

Examples:
  cfg role assigned --account alice
  cfg role assigned --account alice --output json`,
	Args: cobra.NoArgs,
	RunE: runRoleAssigned,
}

func init() {
	for _, c := range []*cobra.Command{roleAssignCmd, roleRevokeCmd, roleAssignedCmd} {
		c.Flags().StringVar(&roleURL, "url", "", "Controller API URL (env: CFGMS_API_URL)")
		c.Flags().BoolVar(&roleTLSInsecure, "tls-insecure", false, "Skip TLS verification (env: CFGMS_TLS_INSECURE)")
		c.Flags().StringVar(&roleServerName, "server-name", "", "Override TLS server name for certificate verification")
		c.Flags().StringVar(&roleSubjectAccount, "account", "", "Username of the account (required)")
	}
	for _, c := range []*cobra.Command{roleAssignCmd, roleRevokeCmd} {
		c.Flags().StringVar(&roleSubjectJustification, "justification", "",
			"Why the change is made, 10 to 1000 plain-text characters, sent as X-Justification (required)")
	}
	roleRevokeCmd.Flags().BoolVar(&roleSubjectRevokeSetUp, "revoke-set-up", false, revokeSetUpFlagHelp+
		". The exit status is non-zero when the revocation is incomplete or the controller does not confirm it")
}

// apiSubjectRole mirrors api.RoleInfo, one role of GET /rbac/subjects/{id}/roles.
type apiSubjectRole struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
	TenantID    string   `json:"tenant_id"`
	QuerySetID  string   `json:"query_set_id"`
	QueryLimit  int32    `json:"query_limit"`
}

// roleSubjectJustificationValue is --justification as it is sent: trimmed, within the
// controller's 10-1000 characters and plain text (printable ASCII and Latin-1, the web
// console's rule). Anything else is refused before a request is made.
func roleSubjectJustificationValue() (string, error) {
	if strings.TrimSpace(roleSubjectJustification) == "" {
		return "", errors.New("--justification is required: say why the change is made (10 to 1000 characters); nothing was sent")
	}
	j, err := validateCrossingJustification(roleSubjectJustification)
	if err != nil {
		return "", fmt.Errorf("--justification: %w; nothing was sent", err)
	}
	for _, r := range j {
		if (r < 0x20 || r > 0x7e) && (r < 0xa0 || r > 0xff) {
			return "", errors.New("--justification must use plain text characters only; nothing was sent")
		}
	}
	return j, nil
}

// roleSubjectAccountValue is --account, checked against the controller's username rule.
func roleSubjectAccountValue() (string, error) {
	if roleSubjectAccount == "" {
		return "", errors.New("--account is required: the username of the account; nothing was sent")
	}
	if err := checkAccountUsername("--account", roleSubjectAccount); err != nil {
		return "", fmt.Errorf("%w; nothing was sent", err)
	}
	return roleSubjectAccount, nil
}

// roleSubjectID resolves username to the account ID, the RBAC subject the role routes take,
// with GET /api/v1/accounts/{username} (account:get).
func roleSubjectID(ctx context.Context, client *APIClient, username string) (string, error) {
	resp, err := client.doRequest(ctx, http.MethodGet, accountPath(username, ""), nil)
	if err != nil {
		return "", fmt.Errorf("failed to look up account %q: %w", triggerText(username), err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", accountLookupError(resp, username)
	}
	var acct apiAccountInfo
	if err := decodeAccountData(resp.Body, &acct); err != nil {
		return "", fmt.Errorf("failed to look up account %q: %w", triggerText(username), err)
	}
	if acct.ID == "" {
		return "", fmt.Errorf("the controller did not return the ID of account %q", triggerText(username))
	}
	return acct.ID, nil
}

// accountLookupError explains a refused account lookup: not found, a caller without
// account:get, or the controller's own answer made safe for the terminal.
func accountLookupError(resp *http.Response, username string) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_, code, _ := parseCrossingBody(body)
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("account %q not found", triggerText(username))
	case resp.StatusCode == http.StatusForbidden && code == insufficientPermissionsCode:
		return fmt.Errorf("failed to look up account %q: you do not hold account:get, which cfg needs to find the "+
			"account's ID", triggerText(username))
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return crossingError(resp, fmt.Sprintf("failed to look up account %q", triggerText(username)))
}

// subjectRolesPath is /api/v1/rbac/subjects/<id>/roles<suffix> with the ID escaped.
func subjectRolesPath(subjectID, suffix string) string {
	return "/api/v1/rbac/subjects/" + url.PathEscape(subjectID) + "/roles" + suffix
}

// roleSubjectCall sends one role request and returns the body of a want answer; any other
// answer is explained by roleSubjectError.
func roleSubjectCall(ctx context.Context, client *APIClient, method, path string, body []byte, want int, action, roleID string) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	resp, err := client.doRequest(ctx, method, path, rd)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", action, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != want {
		return nil, roleSubjectError(resp, action, roleID)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("%s: failed to read the response: %w", action, err)
	}
	return raw, nil
}

// roleSubjectError explains a refused role request in one sentence per known code; any
// other answer (a tenant crossing challenge included) is explained by crossingError with
// the controller's text made safe for the terminal.
func roleSubjectError(resp *http.Response, action, roleID string) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_, code, _ := parseCrossingBody(body)
	role := triggerText(roleID)
	switch code {
	case insufficientPermissionsCode:
		return fmt.Errorf("%s: you do not hold the permission this needs (rbac:assign-role to assign, "+
			"rbac:revoke-role to revoke, rbac:list-subject-roles to list)", action)
	case "JUSTIFICATION_REQUIRED":
		return fmt.Errorf("%s: the controller requires a justification of 10 to 1000 characters (--justification)", action)
	case "SUBJECT_NOT_FOUND":
		return fmt.Errorf("%s: no such account subject in a tenant you can reach", action)
	case "ROLE_NOT_FOUND":
		return fmt.Errorf("%s: role %q not found in a tenant you can reach", action, role)
	case "SYSTEM_ROLE_IMMUTABLE":
		return fmt.Errorf("%s: role %q is a system role, which cannot be assigned to an account this way", action, role)
	case "ROLE_TENANT_MISMATCH":
		return fmt.Errorf("%s: role %q belongs to another tenant than the account", action, role)
	case "ESCALATION_BLOCKED":
		return fmt.Errorf("%s: the privilege escalation prevention of the controller refused role %q; "+
			"after many role changes in a short time, wait 10 minutes and try again", action, role)
	case "REVOKE_SET_UP_NOT_PERMITTED":
		return fmt.Errorf("%s: revoking what this account set up needs account:update and an account of the role's "+
			"tenant within your scope; nothing was revoked, the role included", action)
	case "SERVICE_UNAVAILABLE":
		return fmt.Errorf("%s: the controller's RBAC service is not available", action)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return crossingError(resp, action)
}

// roleSubjectAssigned returns the roles of subjectID and the controller's body.
func roleSubjectAssigned(ctx context.Context, client *APIClient, subjectID string) ([]apiSubjectRole, []byte, error) {
	raw, err := roleSubjectCall(ctx, client, http.MethodGet, subjectRolesPath(subjectID, ""), nil, http.StatusOK,
		"failed to list the account's roles", "")
	if err != nil {
		return nil, nil, err
	}
	var roles []apiSubjectRole
	if err := decodeAccountData(bytes.NewReader(raw), &roles); err != nil {
		return nil, nil, err
	}
	return roles, raw, nil
}

// roleChange is the target of a cfg role assign or revoke: the account, its RBAC subject,
// the justification to send and the client to send it with.
type roleChange struct {
	client        *APIClient
	username      string
	subjectID     string
	justification string
}

// resolveRoleChange checks --account and --justification (nothing is sent when either is
// refused), then resolves the account to its RBAC subject.
func resolveRoleChange(ctx context.Context) (*roleChange, error) {
	username, err := roleSubjectAccountValue()
	if err != nil {
		return nil, err
	}
	justification, err := roleSubjectJustificationValue()
	if err != nil {
		return nil, err
	}
	client, err := getRoleClient()
	if err != nil {
		return nil, fmt.Errorf("failed to create API client: %w", err)
	}
	subjectID, err := roleSubjectID(ctx, client, username)
	if err != nil {
		return nil, err
	}
	return &roleChange{client: client, username: username, subjectID: subjectID, justification: justification}, nil
}

// send sends the role change with its justification header.
func (rc *roleChange) send(ctx context.Context, method, suffix string, body []byte, want int, action, roleID string) ([]byte, error) {
	ctx, err := withRequestHeader(ctx, justificationHeader, rc.justification)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", action, err)
	}
	return roleSubjectCall(ctx, rc.client, method, subjectRolesPath(rc.subjectID, suffix), body, want, action, roleID)
}

func runRoleAssign(cmd *cobra.Command, args []string) error {
	roleID := args[0]
	ctx := cmd.Context()
	rc, err := resolveRoleChange(ctx)
	if err != nil {
		return err
	}
	// The controller stores a second assignment of a role the account already holds, so the
	// assignment is read first.
	roles, _, err := roleSubjectAssigned(ctx, rc.client, rc.subjectID)
	if err != nil {
		return err
	}
	if subjectHoldsRole(roles, roleID) {
		return fmt.Errorf("role %s is already assigned to account %s; nothing was assigned",
			triggerText(roleID), triggerText(rc.username))
	}
	body, err := json.Marshal(map[string]string{"role_id": roleID})
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}
	raw, err := rc.send(ctx, http.MethodPost, "", body, http.StatusCreated, "failed to assign the role", roleID)
	if err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, raw)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Assigned role %s to account %s\n", triggerText(roleID), triggerText(rc.username))
	return nil
}

func runRoleRevoke(cmd *cobra.Command, args []string) error {
	roleID := args[0]
	ctx := cmd.Context()
	rc, err := resolveRoleChange(ctx)
	if err != nil {
		return err
	}
	// The controller answers a revoke of a role the account does not hold as an internal
	// error, so the assignment is read first.
	roles, _, err := roleSubjectAssigned(ctx, rc.client, rc.subjectID)
	if err != nil {
		return err
	}
	if !subjectHoldsRole(roles, roleID) {
		return fmt.Errorf("role %s is not assigned to account %s; nothing was revoked (see 'cfg role assigned --account %s')",
			triggerText(roleID), triggerText(rc.username), triggerText(rc.username))
	}
	suffix := "/" + url.PathEscape(roleID)
	if roleSubjectRevokeSetUp {
		suffix += "?revoke_set_up=true"
	}
	raw, err := rc.send(ctx, http.MethodDelete, suffix, nil, http.StatusOK, "failed to revoke the role", roleID)
	if err != nil {
		return err
	}
	return printRoleRevoked(cmd, raw, roleID, rc.username)
}

// printRoleRevoked prints a role revoke's answer: the controller's JSON with --output json,
// else one line; then what the person set up: revoked (with --revoke-set-up, reported as
// cfg account update reports it) or kept, with how to revoke it later.
func printRoleRevoked(cmd *cobra.Command, raw []byte, roleID, username string) error {
	jsonOut := automationJSON()
	out := cmd.OutOrStdout()
	if jsonOut {
		if err := printAutomationJSON(cmd, raw); err != nil {
			return err
		}
		// Standard output stays the controller's JSON alone.
		out = cmd.ErrOrStderr()
	} else {
		_, _ = fmt.Fprintf(out, "Revoked role %s from account %s\n", triggerText(roleID), triggerText(username))
	}
	if !roleSubjectRevokeSetUp {
		_, _ = fmt.Fprintf(out, roleKeepsSetUpLine+"\n", triggerText(username))
		return nil
	}
	return reportSetUpRevocationTo(cmd, decodeSetUpRevocation(bytes.NewReader(raw)), " The role itself was revoked.",
		setUpRetryAdvice(username, false), jsonOut)
}

// subjectHoldsRole reports whether roleID is among roles.
func subjectHoldsRole(roles []apiSubjectRole, roleID string) bool {
	for _, r := range roles {
		if r.ID == roleID {
			return true
		}
	}
	return false
}

func runRoleAssigned(cmd *cobra.Command, _ []string) error {
	username, err := roleSubjectAccountValue()
	if err != nil {
		return err
	}
	client, err := getRoleClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}
	ctx := cmd.Context()
	subjectID, err := roleSubjectID(ctx, client, username)
	if err != nil {
		return err
	}
	roles, raw, err := roleSubjectAssigned(ctx, client, subjectID)
	if err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, raw)
	}
	if len(roles) == 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Account %s has no roles assigned.\n", triggerText(username))
		printOwnQuerySetNote(cmd, client, subjectID)
		return nil
	}
	rows := [][]string{{"ID", "NAME", "TENANT", "QUERY SET", "LIMIT/MIN", "DESCRIPTION"}}
	for _, r := range roles {
		rows = append(rows, []string{triggerCell(r.ID), triggerCell(r.Name), triggerCell(r.TenantID),
			triggerCell(r.QuerySetID), strconv.FormatInt(int64(r.QueryLimit), 10), triggerCell(r.Description)})
	}
	if err := writeTriggerRows(cmd.OutOrStdout(), rows); err != nil {
		return err
	}
	printOwnQuerySetNote(cmd, client, subjectID)
	return nil
}
