// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// The deleted accounts (Epic #6490): cfg account deleted list, set-up and revoke-set-up. A
// deleted person's schedules and triggers keep running and the workflow versions they
// published keep verifying until an administrator revokes what they set up, which these
// verbs keep possible after the delete.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/spf13/cobra"
)

// apiDeletedAccount mirrors api.DeletedAccountInfo.
type apiDeletedAccount struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	TenantID  string    `json:"tenant_id"`
	RootScope bool      `json:"root_scope"`
	DeletedAt time.Time `json:"deleted_at"`
}

// apiDeletedAccountList mirrors api.DeletedAccountList.
type apiDeletedAccountList struct {
	DeletedAccounts []apiDeletedAccount `json:"deleted_accounts"`
	Skipped         int                 `json:"skipped"`
}

// apiDeletedAccountRevokeSetUp is the answer of POST /deleted-accounts/{id}/revoke-set-up.
type apiDeletedAccountRevokeSetUp struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	apiSetUpRevocation
}

// accountDeletedCmd groups the deleted-account verbs.
var accountDeletedCmd = &cobra.Command{
	Use:   "deleted",
	Short: "List deleted accounts and revoke what they set up",
	Long: `List the deleted accounts in your scope and revoke what a deleted person set up.

A deleted person's schedules and triggers keep running (except one outside the root tenant
whose owner was root-bound) and the workflow versions they published keep verifying until an
administrator revokes what that person set up. A deleted account is named by its account ID:
a username can be used again by a new account.`,
}

// accountDeletedListCmd implements cfg account deleted list.
var accountDeletedListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the deleted accounts in your scope",
	Long: `List the deleted accounts in the tenants you can see: ID, USERNAME, TENANT, ROOT (root-scope)
and DELETED (when), most recently deleted first. A stored record that cannot be read is not
listed; for a root administrator the count of such records is printed on standard error. An
account whose delete did not complete is not listed: it is not deleted.

Examples:
  cfg account deleted list
  cfg account deleted list --json`,
	Args: cobra.NoArgs,
	RunE: runAccountDeletedList,
}

// accountDeletedSetUpCmd implements cfg account deleted set-up.
var accountDeletedSetUpCmd = &cobra.Command{
	Use:   "set-up <id>",
	Short: "List the schedules and triggers a deleted account set up",
	Long: `List the schedules and triggers the deleted account owns, in the tenants you can see, as
'cfg account set-up' does for a live account. This is what 'cfg account deleted revoke-set-up <id>'
would stop; it also revokes every workflow version the person published, which this list does
not show.

Examples:
  cfg account deleted set-up 3f0c...`,
	Args: cobra.ExactArgs(1),
	RunE: runAccountDeletedSetUp,
}

// accountDeletedRevokeSetUpCmd implements cfg account deleted revoke-set-up.
var accountDeletedRevokeSetUpCmd = &cobra.Command{
	Use:   "revoke-set-up <id>",
	Short: "Revoke the schedules, triggers and workflow publications a deleted account set up",
	Long: `Revoke every schedule and trigger the deleted account owns, in every tenant (the response
names only those in tenants you can see), and every workflow version the person published, as
'cfg account revoke-set-up' does for a live account. A revoked trigger stops with the
reason owner_access_revoked and your name, and runs only after a person claims it. A revoked
publication stops verifying in every tenant until a person who may publish publishes the
version again. Find the ID with 'cfg account deleted list'.
Use --force to skip the confirmation prompt.

Exit status is non-zero when the revocation is incomplete (the publications or a trigger could
not be revoked); the warning on standard error names what failed. Run the command again to
retry.

Examples:
  cfg account deleted revoke-set-up 3f0c...
  cfg account deleted revoke-set-up 3f0c... --force`,
	Args: cobra.ExactArgs(1),
	RunE: runAccountDeletedRevokeSetUp,
}

func init() {
	accountDeletedListCmd.Flags().BoolVar(&accountJSONOutput, "json", false, "Emit JSON output")
	accountDeletedSetUpCmd.Flags().BoolVar(&accountJSONOutput, "json", false, "Emit JSON output")
	accountDeletedRevokeSetUpCmd.Flags().BoolVar(&accountForce, "force", false, "Skip confirmation prompt")
	accountDeletedRevokeSetUpCmd.Flags().BoolVar(&accountJSONOutput, "json", false, "Emit JSON output")
	accountDeletedCmd.AddCommand(accountDeletedListCmd, accountDeletedSetUpCmd, accountDeletedRevokeSetUpCmd)
	accountCmd.AddCommand(accountDeletedCmd)
}

// deletedAccountPath is /api/v1/deleted-accounts/<id><suffix> with the ID escaped.
func deletedAccountPath(id, suffix string) string {
	return "/api/v1/deleted-accounts/" + url.PathEscape(id) + suffix
}

// DeletedAccounts calls GET /api/v1/deleted-accounts.
func (c *APIClient) DeletedAccounts(ctx context.Context) (*apiDeletedAccountList, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/api/v1/deleted-accounts", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}
	var out apiDeletedAccountList
	if err := decodeAccountData(resp.Body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeletedAccountSetUp calls GET /api/v1/deleted-accounts/{id}/set-up.
func (c *APIClient) DeletedAccountSetUp(ctx context.Context, id string) (*apiAccountSetUp, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, deletedAccountPath(id, "/set-up"), nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, deletedAccountNotFound(resp, id)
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

// deletedAccountNotFound is the error of a 404 on a deleted-account route: the account
// still exists (ACCOUNT_NOT_DELETED, a delete that did not complete), or no deleted
// account with the ID is in the caller's scope.
func deletedAccountNotFound(resp *http.Response, id string) error {
	if apiErrorCode(resp) == "ACCOUNT_NOT_DELETED" {
		return fmt.Errorf("account %s is not deleted: use the cfg account commands on it, or retry the delete", triggerText(id))
	}
	return fmt.Errorf("deleted account not found: %s", triggerText(id))
}

// DeletedAccountRevokeSetUp calls POST /api/v1/deleted-accounts/{id}/revoke-set-up.
func (c *APIClient) DeletedAccountRevokeSetUp(ctx context.Context, id string) (*apiDeletedAccountRevokeSetUp, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, deletedAccountPath(id, "/revoke-set-up"), nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, deletedAccountNotFound(resp, id)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}
	// A body that does not decode is left unconfirmed, and the caller says so.
	var out apiDeletedAccountRevokeSetUp
	if decodeAccountData(resp.Body, &out) != nil {
		out = apiDeletedAccountRevokeSetUp{}
	}
	return &out, nil
}

func runAccountDeletedList(cmd *cobra.Command, _ []string) error {
	client, err := getAccountClient()
	if err != nil {
		return err
	}
	res, err := client.DeletedAccounts(cmd.Context())
	if err != nil {
		return fmt.Errorf("failed to list deleted accounts: %w", err)
	}
	if res.Skipped > 0 {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: %d stored deleted-account records could not be read and are not listed.\n", res.Skipped)
	}
	if accountJSONOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(res)
	}
	if len(res.DeletedAccounts) == 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No deleted accounts you can see.")
		return nil
	}
	rows := [][]string{{"ID", "USERNAME", "TENANT", "ROOT", "DELETED"}}
	for _, d := range res.DeletedAccounts {
		root := "no"
		if d.RootScope {
			root = "yes"
		}
		rows = append(rows, []string{triggerCell(d.ID), triggerCell(d.Username), triggerCell(d.TenantID), root,
			d.DeletedAt.UTC().Format(time.RFC3339)})
	}
	return writeTriggerRows(cmd.OutOrStdout(), rows)
}

func runAccountDeletedSetUp(cmd *cobra.Command, args []string) error {
	client, err := getAccountClient()
	if err != nil {
		return err
	}
	res, err := client.DeletedAccountSetUp(cmd.Context(), args[0])
	if err != nil {
		return fmt.Errorf("failed to list what the deleted account set up: %w", err)
	}
	return printAccountSetUp(cmd, res)
}

func runAccountDeletedRevokeSetUp(cmd *cobra.Command, args []string) error {
	id := args[0]
	if err := confirmDestructive(cmd,
		fmt.Sprintf("Revoke the schedules, triggers and workflow publications deleted account %q set up? "+
			"A person must claim each trigger to resume it and publish each workflow version again.", id),
		accountForce); err != nil {
		return err
	}
	client, err := getAccountClient()
	if err != nil {
		return err
	}
	res, err := client.DeletedAccountRevokeSetUp(cmd.Context(), id)
	if err != nil {
		return fmt.Errorf("failed to revoke what the deleted account set up: %w", err)
	}
	if accountJSONOutput {
		if err := json.NewEncoder(cmd.OutOrStdout()).Encode(res); err != nil {
			return err
		}
	}
	return reportSetUpRevocationRetry(cmd, res.apiSetUpRevocation, false,
		fmt.Sprintf(" Retry with: cfg account deleted revoke-set-up %s", triggerText(id)))
}
