// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// The own query set of an account (Issue #6542): cfg account set-query-set and
// show-query-set, and the line cfg role assigned prints about it. The set decides alone
// what the account may ask, in place of the sets of its roles. The routes are
// GET and PUT /api/v1/rbac/subjects/{account-id}/query-set.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/spf13/cobra"
)

// accountQuerySetRemove is --remove of cfg account set-query-set.
var accountQuerySetRemove bool

// ownQuerySetRule is what cfg says an own query set does.
const ownQuerySetRule = "It decides alone what the account may ask, in place of the sets of its roles."

var accountSetQuerySetCmd = &cobra.Command{
	Use:   "set-query-set <username>",
	Short: "Set or remove the own query set of an account",
	Long: `Set or remove the own query set of the account <username>
(PUT /api/v1/rbac/subjects/{account-id}/query-set, which needs rbac:update-role and takes a
presence tap). cfg first looks the account up by username (GET /api/v1/accounts/{username},
which needs account:get).

An own set decides alone what the account may ask, in place of the sets of its roles, in
every tenant that a role of the account reaches. The query limit still comes from the roles.
The set is a shipped set or a custom set of the account's tenant or of a tenant above it.

Give exactly one of --query-set and --remove. --remove takes the own set away, and the sets
of the roles apply again.

--justification is required (10 to 1000 plain-text characters).

Examples:
  cfg account set-query-set alice --query-set agent-default --justification "on-call rotation"
  cfg account set-query-set alice --remove --justification "on-call rotation ended"`,
	Args: accountUsernameArgs(1),
	RunE: runAccountSetQuerySet,
}

var accountShowQuerySetCmd = &cobra.Command{
	Use:   "show-query-set <username>",
	Short: "Show the own query set of an account",
	Long: `Show the own query set of the account <username>
(GET /api/v1/rbac/subjects/{account-id}/query-set, which needs rbac:list-subject-roles). cfg
first looks the account up by username (GET /api/v1/accounts/{username}), which needs
account:get. --output json prints the controller's response unchanged.

Example:
  cfg account show-query-set alice`,
	Args: accountUsernameArgs(1),
	RunE: runAccountShowQuerySet,
}

func init() {
	flags := accountSetQuerySetCmd.Flags()
	flags.StringVar(&roleQuerySetID, "query-set", "", "ID of the query set the account gets")
	flags.BoolVar(&accountQuerySetRemove, "remove", false, "Take the own query set away; the sets of the roles apply again")
	flags.StringVar(&roleSettingJustification, "justification", "",
		"Why the change is made, 10 to 1000 plain-text characters, sent as X-Justification (required)")
	accountCmd.AddCommand(accountSetQuerySetCmd, accountShowQuerySetCmd)
}

// subjectQuerySetPath is /api/v1/rbac/subjects/<id>/query-set with the ID escaped.
func subjectQuerySetPath(subjectID string) string {
	return "/api/v1/rbac/subjects/" + url.PathEscape(subjectID) + "/query-set"
}

// errNoOwnQuerySetRoute is the answer of a controller that does not have the route, or
// that does not find the account.
var errNoOwnQuerySetRoute = errors.New("the controller has no own query set to show for this account (404)")

// readOwnQuerySet returns the ID of the own query set of subjectID, empty for none, and
// the controller's body.
func readOwnQuerySet(ctx context.Context, client *APIClient, subjectID string) (string, []byte, error) {
	const action = "failed to read the own query set of the account"
	resp, err := client.doRequest(ctx, http.MethodGet, subjectQuerySetPath(subjectID), nil)
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", action, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return "", nil, fmt.Errorf("%s: %w", action, errNoOwnQuerySetRoute)
	}
	if resp.StatusCode != http.StatusOK {
		return "", nil, crossingError(resp, action)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", nil, fmt.Errorf("%s: failed to read the response: %w", action, err)
	}
	var own struct {
		QuerySetID string `json:"query_set_id"`
	}
	if err := decodeAccountData(bytes.NewReader(raw), &own); err != nil {
		return "", nil, fmt.Errorf("%s: %w", action, err)
	}
	return own.QuerySetID, raw, nil
}

// printOwnQuerySetNote adds to cfg role assigned the own query set of the account, when it
// has one. A controller without the route adds nothing; another failure is a warning,
// because the roles are already listed.
func printOwnQuerySetNote(cmd *cobra.Command, client *APIClient, subjectID string) {
	id, _, err := readOwnQuerySet(cmd.Context(), client, subjectID)
	switch {
	case errors.Is(err, errNoOwnQuerySetRoute):
	case err != nil:
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: %v\n", err)
	case id != "":
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Own query set: %s. %s\n", triggerText(id), ownQuerySetRule)
	}
}

// accountSubject is the API client of an account command and the RBAC subject of username.
func accountSubject(ctx context.Context, username string) (*APIClient, string, error) {
	client, err := getAccountClient()
	if err != nil {
		return nil, "", fmt.Errorf("failed to create API client: %w", err)
	}
	subjectID, err := roleSubjectID(ctx, client, username)
	if err != nil {
		return nil, "", err
	}
	return client, subjectID, nil
}

func runAccountSetQuerySet(cmd *cobra.Command, args []string) error {
	username := args[0]
	given := cmd.Flags().Changed("query-set")
	if given == accountQuerySetRemove {
		return errors.New("give exactly one of --query-set <id> and --remove; nothing was sent")
	}
	if given && roleQuerySetID == "" {
		return errors.New("--query-set needs the ID of a query set; use --remove to take the own set away; nothing was sent")
	}
	setID, done := roleQuerySetID,
		fmt.Sprintf("Account %s now has the own query set %s. %s", triggerText(username), triggerText(roleQuerySetID), ownQuerySetRule)
	if accountQuerySetRemove {
		setID, done = "", fmt.Sprintf("Account %s has no own query set; the sets of its roles apply", triggerText(username))
	}
	// A missing justification is refused before the account is looked up.
	justification, err := settingJustification()
	if err != nil {
		return err
	}
	client, subjectID, err := accountSubject(cmd.Context(), username)
	if err != nil {
		return err
	}
	return putSetting(cmd, client, justification, subjectQuerySetPath(subjectID), map[string]any{"query_set_id": setID},
		"failed to set the query set of the account", done)
}

func runAccountShowQuerySet(cmd *cobra.Command, args []string) error {
	username := args[0]
	client, subjectID, err := accountSubject(cmd.Context(), username)
	if err != nil {
		return err
	}
	id, raw, err := readOwnQuerySet(cmd.Context(), client, subjectID)
	if err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, raw)
	}
	if id == "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Account %s has no own query set: the sets of its roles count.\n", triggerText(username))
		return nil
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Own query set of account %s: %s. %s\n", triggerText(username), triggerText(id), ownQuerySetRule)
	return nil
}
