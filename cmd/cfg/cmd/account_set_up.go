// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// What an account set up (Epic #6490): cfg account update/delete --revoke-set-up, cfg account
// set-up and cfg account revoke-set-up. A change to a person's access leaves the schedules and
// triggers they own running and the workflow versions they published verifying; an
// administrator who asks may also revoke them.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

// accountUpdateRevokeSetUp and accountDeleteRevokeSetUp are --revoke-set-up of cfg account
// update and cfg account delete.
var accountUpdateRevokeSetUp, accountDeleteRevokeSetUp bool

// apiSetUpRevocation mirrors api.SetUpRevocation, the revoke-set-up part of a response.
// RevokedSetUp is a pointer so that a response without the key (an old controller, a 204, a
// rewritten body) is told apart from an empty revocation: it is not confirmed.
//
// PublicationsRevoked is a pointer for the same reason: nil means the controller did not say
// whether the person's workflow publications were revoked.
type apiSetUpRevocation struct {
	RevokedSetUp        *[]string `json:"revoked_set_up,omitempty"`
	RevokeFailed        []string  `json:"revoke_failed,omitempty"`
	PublicationsRevoked *bool     `json:"publications_revoked,omitempty"`
	RevokeIncomplete    bool      `json:"revoke_incomplete,omitempty"`
}

// confirmed reports whether the controller answered with the revoked list.
func (r apiSetUpRevocation) confirmed() bool { return r.RevokedSetUp != nil }

// publicationsRevoked reports whether the controller said it revoked the person's workflow
// publications.
func (r apiSetUpRevocation) publicationsRevoked() bool {
	return r.PublicationsRevoked != nil && *r.PublicationsRevoked
}

// revokedIDs is the ids the controller says it revoked.
func (r apiSetUpRevocation) revokedIDs() []string {
	if r.RevokedSetUp == nil {
		return nil
	}
	return *r.RevokedSetUp
}

// apiSetUpItem mirrors api.SetUpItem.
type apiSetUpItem struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	TenantID      string `json:"tenant_id"`
	Status        string `json:"status"`
	StoppedReason string `json:"stopped_reason,omitempty"`
}

// apiAccountSetUp mirrors api.AccountSetUpResponse.
type apiAccountSetUp struct {
	Username string         `json:"username"`
	SetUp    []apiSetUpItem `json:"set_up"`
}

// apiAccountRevokeSetUp is the answer of POST /accounts/{username}/revoke-set-up.
type apiAccountRevokeSetUp struct {
	Username string `json:"username"`
	apiSetUpRevocation
}

const revokeSetUpFlagHelp = "Also revoke the schedules and triggers this person set up and the workflow versions they published. " +
	"Without it the schedules and triggers keep running under the person and the published versions keep verifying"

// accountSetUpCmd implements cfg account set-up.
var accountSetUpCmd = &cobra.Command{
	Use:   "set-up <username>",
	Short: "List the schedules and triggers an account set up",
	Long: `List the schedules and triggers the account owns, in the tenants you can see: ID, NAME,
TYPE, TENANT, STATUS and STOPPED (why the controller stopped it, "-" when it did not). This is
what 'cfg account revoke-set-up <username>' and the --revoke-set-up flag of 'cfg account update'
and 'cfg account delete' would stop; they also revoke every workflow version the person
published, which this list does not show.

Without a revocation, changing or removing an account's access leaves its schedules and
triggers running under it and the workflow versions it published verifying.

Examples:
  cfg account set-up alice
  cfg account set-up alice --json`,
	Args: accountUsernameArgs(1),
	RunE: runAccountSetUp,
}

// accountRevokeSetUpCmd implements cfg account revoke-set-up.
var accountRevokeSetUpCmd = &cobra.Command{
	Use:   "revoke-set-up <username>",
	Short: "Revoke the schedules, triggers and workflow publications an account set up",
	Long: `Revoke every schedule and trigger the account owns, in every tenant (the response names
only those in tenants you can see), and every workflow version the account published. A
revoked trigger stops with the reason owner_access_revoked and your name; it cannot be
enabled again, and runs only after a person claims it ('cfg workflow trigger claim <id>
--version <version>'). A revoked publication stops verifying in every tenant, so no manual
run, trigger or automation grant starts that version until a person who may publish
publishes it again. The account itself is not changed.

This is the same revocation as --revoke-set-up on 'cfg account update' and 'cfg account delete';
use it to retry one that was incomplete, or to revoke later. Without a revocation, the person's
schedules and triggers keep running under them and the versions they published keep verifying.
Use --force to skip the confirmation prompt.

Exit status is non-zero when the revocation is incomplete (the publications or a trigger could
not be revoked); the warning on standard error names what failed. Run the command again to
retry.

Examples:
  cfg account revoke-set-up alice
  cfg account revoke-set-up alice --force`,
	Args: accountUsernameArgs(1),
	RunE: runAccountRevokeSetUp,
}

func init() {
	accountUpdateCmd.Flags().BoolVar(&accountUpdateRevokeSetUp, "revoke-set-up", false, revokeSetUpFlagHelp+
		". Only with --disabled=true or --permission (a change that can remove access). The exit status is non-zero "+
		"when the revocation is incomplete or the controller does not confirm it")
	accountDeleteCmd.Flags().BoolVar(&accountDeleteRevokeSetUp, "revoke-set-up", false, revokeSetUpFlagHelp+
		". The exit status is non-zero when the revocation is incomplete or the controller does not confirm it")
	accountSetUpCmd.Flags().BoolVar(&accountJSONOutput, "json", false, "Emit JSON output")
	accountRevokeSetUpCmd.Flags().BoolVar(&accountForce, "force", false, "Skip confirmation prompt")
	accountRevokeSetUpCmd.Flags().BoolVar(&accountJSONOutput, "json", false, "Emit JSON output")
	accountCmd.AddCommand(accountSetUpCmd)
	accountCmd.AddCommand(accountRevokeSetUpCmd)
}

// accountPath is /api/v1/accounts/<username><suffix> with the username escaped.
func accountPath(username, suffix string) string {
	return "/api/v1/accounts/" + url.PathEscape(username) + suffix
}

// AccountSetUp calls GET /api/v1/accounts/{username}/set-up.
func (c *APIClient) AccountSetUp(ctx context.Context, username string) (*apiAccountSetUp, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, accountPath(username, "/set-up"), nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("account not found: %s", username)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}
	var out apiAccountSetUp
	if err := decodeAccountData(resp.Body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AccountRevokeSetUp calls POST /api/v1/accounts/{username}/revoke-set-up.
func (c *APIClient) AccountRevokeSetUp(ctx context.Context, username string) (*apiAccountRevokeSetUp, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, accountPath(username, "/revoke-set-up"), nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("account not found: %s", username)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}
	// A body that does not decode is left unconfirmed, and the caller says so.
	var out apiAccountRevokeSetUp
	if decodeAccountData(resp.Body, &out) != nil {
		out = apiAccountRevokeSetUp{}
	}
	return &out, nil
}

// decodeAccountData decodes the "data" member of a controller success envelope into out.
func decodeAccountData(r io.Reader, out any) error {
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(r).Decode(&envelope); err != nil {
		return fmt.Errorf("failed to decode response: %w", err)
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return fmt.Errorf("failed to decode account data: %w", err)
	}
	return nil
}

// decodeSetUpRevocation reads the revoke-set-up part of a 200 response body; a body with none
// (or none that decodes) is an unconfirmed revocation (confirmed reports false).
func decodeSetUpRevocation(r io.Reader) apiSetUpRevocation {
	var out apiSetUpRevocation
	if decodeAccountData(r, &out) != nil {
		return apiSetUpRevocation{}
	}
	return out
}

// reportSetUpRevocation prints what a revoke-set-up request revoked and, when it is incomplete
// or not confirmed, the warning on standard error. It returns an error (non-zero exit status)
// in either case. changeWritten says the account change was written before the revocation ran;
// deleted says the account no longer exists, so the retry is the deleted-account verb.
func reportSetUpRevocation(cmd *cobra.Command, username string, rev apiSetUpRevocation, changeWritten, deleted bool) error {
	return reportSetUpRevocationRetry(cmd, rev, changeWritten, setUpRetryAdvice(username, deleted))
}

// reportSetUpRevocationRetry is reportSetUpRevocation with retry, the advice its warning
// ends with.
func reportSetUpRevocationRetry(cmd *cobra.Command, rev apiSetUpRevocation, changeWritten bool, retry string) error {
	written := ""
	if changeWritten {
		written = " The account change itself was written."
	}
	return reportSetUpRevocationTo(cmd, rev, written, retry, accountJSONOutput)
}

// reportSetUpRevocationTo is reportSetUpRevocationRetry with written, the sentence its
// warnings say about the change made before the revocation ("" for none); quiet leaves out
// the lines that say what was revoked (the caller printed the controller's JSON), never
// the warning.
func reportSetUpRevocationTo(cmd *cobra.Command, rev apiSetUpRevocation, written, retry string, quiet bool) error {
	if !rev.confirmed() {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "Warning: the controller did not confirm the revocation, so the schedules, triggers and workflow publications may not be revoked."+
			written+retry)
		return errors.New("the revocation of what the account set up was not confirmed")
	}
	if !quiet {
		printSetUpRevoked(cmd, rev)
	}
	// A controller that does not say whether it revoked the publications (one that
	// predates it) is not taken to have revoked them.
	if !rev.RevokeIncomplete && rev.PublicationsRevoked != nil {
		return nil
	}
	msg := "Warning: the revocation is incomplete." + written + setUpNotRevoked(rev)
	_, _ = fmt.Fprintln(cmd.ErrOrStderr(), msg+retry)
	return errors.New("the revocation of what the account set up is incomplete")
}

// printSetUpRevoked prints the triggers revoked and, when the controller says so, that the
// person's workflow publications were revoked.
func printSetUpRevoked(cmd *cobra.Command, rev apiSetUpRevocation) {
	ids := rev.revokedIDs()
	line := fmt.Sprintf("Revoked %d schedules and triggers", len(ids))
	if len(ids) > 0 {
		line += ": " + joinTriggerIDs(ids)
	}
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), line)
	if rev.publicationsRevoked() {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Revoked the workflow versions this person published")
	}
}

// setUpNotRevoked says what an incomplete revocation left: the workflow publications
// when they were not revoked or the controller did not say, and the triggers that failed.
func setUpNotRevoked(rev apiSetUpRevocation) string {
	msg := ""
	switch {
	case rev.PublicationsRevoked == nil:
		msg = " The controller did not say whether the workflow versions this person published were revoked; they may still verify."
	case !*rev.PublicationsRevoked:
		msg = " The workflow versions this person published were not revoked."
	}
	if len(rev.RevokeFailed) > 0 {
		msg += " Not revoked: " + joinTriggerIDs(rev.RevokeFailed) + "."
	}
	return msg
}

// setUpRetryAdvice is what to do about a trigger that was not revoked. The username route
// answers 404 for a deleted account, so after a delete the retry is the deleted-account
// verb, which takes the account ID, and the advice says what happens until then.
func setUpRetryAdvice(username string, deleted bool) string {
	if deleted {
		return " The account is deleted: retry with 'cfg account deleted revoke-set-up <id>' (the ID is in " +
			"'cfg account deleted list'). Until then those triggers keep running, except one outside the root tenant whose " +
			"owner was root-bound (root-scope or in the root tenant): it is refused as owner_deleted fire after fire and " +
			"stopped once it has been refused for at least five minutes."
	}
	return fmt.Sprintf(" Retry with: cfg account revoke-set-up %s", triggerText(username))
}

// joinTriggerIDs is ids, each made safe to print, joined with ", ".
func joinTriggerIDs(ids []string) string {
	safe := make([]string, len(ids))
	for i, id := range ids {
		safe[i] = triggerText(id)
	}
	return strings.Join(safe, ", ")
}

func runAccountSetUp(cmd *cobra.Command, args []string) error {
	client, err := getAccountClient()
	if err != nil {
		return err
	}
	res, err := client.AccountSetUp(cmd.Context(), args[0])
	if err != nil {
		return fmt.Errorf("failed to list what the account set up: %w", err)
	}
	return printAccountSetUp(cmd, res)
}

// printAccountSetUp prints what an account set up, as JSON with --json, else as a table.
func printAccountSetUp(cmd *cobra.Command, res *apiAccountSetUp) error {
	if accountJSONOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(res)
	}
	if len(res.SetUp) == 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "This account owns no schedules or triggers you can see.")
		return nil
	}
	rows := [][]string{{"ID", "NAME", "TYPE", "TENANT", "STATUS", "STOPPED"}}
	for _, it := range res.SetUp {
		rows = append(rows, []string{triggerCell(it.ID), triggerCell(it.Name), triggerCell(it.Type),
			triggerCell(it.TenantID), triggerCell(it.Status), triggerCell(it.StoppedReason)})
	}
	return writeTriggerRows(cmd.OutOrStdout(), rows)
}

func runAccountRevokeSetUp(cmd *cobra.Command, args []string) error {
	username := args[0]
	if err := confirmDestructive(cmd,
		fmt.Sprintf("Revoke the schedules, triggers and workflow publications account %q set up? "+
			"A person must claim each trigger to resume it and publish each workflow version again.", username),
		accountForce); err != nil {
		return err
	}
	client, err := getAccountClient()
	if err != nil {
		return err
	}
	res, err := client.AccountRevokeSetUp(cmd.Context(), username)
	if err != nil {
		return fmt.Errorf("failed to revoke what the account set up: %w", err)
	}
	if accountJSONOutput {
		if err := json.NewEncoder(cmd.OutOrStdout()).Encode(res); err != nil {
			return err
		}
	}
	return reportSetUpRevocation(cmd, username, res.apiSetUpRevocation, false, false)
}
