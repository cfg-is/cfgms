// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package cmd

// Query sets: cfg query-set list, show, kinds, create, update and delete, and
// cfg role set-query-set and set-query-limit. A query set names the fact kinds and
// osquery tables a caller may ask for; the query limit of a role is the number of
// questions one holder may ask in a minute. The controller stores and manages the
// sets, and the set and limit of each role. POST /api/v1/query (cfg query) enforces the
// fact kinds of the sets, POST /api/v1/query/raw (cfg query raw) the tables of the sets
// that allow raw queries, and both the limit.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"gopkg.in/yaml.v3"
)

const querySetsPath = "/api/v1/rbac/query-sets"

// apiQuerySet mirrors api.QuerySetInfo.
type apiQuerySet struct {
	ID          string   `json:"id"`
	TenantID    string   `json:"tenant_id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	FactKinds   []string `json:"fact_kinds"`
	Tables      []string `json:"tables"`
	AllowRaw    bool     `json:"allow_raw"`
	Version     int64    `json:"version"`
	ReadOnly    bool     `json:"read_only"`
}

// apiQuerySetBody is the body of a create or update.
type apiQuerySetBody struct {
	TenantID    string   `json:"tenant_id,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	FactKinds   []string `json:"fact_kinds"`
	Tables      []string `json:"tables"`
	AllowRaw    bool     `json:"allow_raw"`
	Version     int64    `json:"version,omitempty"`
}

// querySetFile is the YAML of --file. A field that is absent is left as it is.
type querySetFile struct {
	TenantID    *string   `yaml:"tenant_id"`
	Name        *string   `yaml:"name"`
	Description *string   `yaml:"description"`
	FactKinds   *[]string `yaml:"fact_kinds"`
	Tables      *[]string `yaml:"tables"`
	AllowRaw    *bool     `yaml:"allow_raw"`
}

var (
	querySetName        string
	querySetDescription string
	querySetFactKinds   []string
	querySetTables      []string
	querySetAllowRaw    bool
	querySetFilePath    string
	querySetTenant      string
	// roleQuerySetID is --query-set of cfg role set-query-set, roleQueryLimit is
	// --per-minute of cfg role set-query-limit, and roleSettingJustification is the
	// --justification of both.
	roleQuerySetID           string
	roleQueryLimit           int32
	roleSettingJustification string
)

var querySetCmd = &cobra.Command{
	Use:   "query-set",
	Short: "Manage query sets",
	Long: `Manage query sets. A query set names the fact kinds and osquery tables a caller may
ask for, and whether it allows raw queries. With a set that allows them, a person and an
agent account alike may write a raw query; API keys and scripts may not. Every RBAC role
has one set, and 'cfg role set-query-set' changes it. An account can have a set of its own,
which counts alone in place of the sets of its roles: 'cfg account set-query-set' sets it.
The sets minimal-technician, agent-default and all are shipped and read-only.

'cfg query' (POST /api/v1/query) enforces the fact kinds of a set, and 'cfg query raw'
(POST /api/v1/query/raw) its tables when it allows raw queries.

Creating, changing and deleting a set takes a presence tap.`,
}

var querySetListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the shipped query sets, those of your tenant and those of the tenants above it",
	Args:  cobra.NoArgs,
	RunE:  runQuerySetList,
}

var querySetShowCmd = &cobra.Command{
	Use:   "show <id>",
	Short: "Show a query set",
	Args:  cobra.ExactArgs(1),
	RunE:  runQuerySetShow,
}

var querySetKindsCmd = &cobra.Command{
	Use:   "kinds",
	Short: "List the fact kinds and safe tables a query set can hold, and the risky tables",
	Long: `List the fact kinds and safe tables a query set can hold. COMMAND LINES marks a table
that is not private but shows command lines or script text, where people put passwords: a
set with raw queries (--allow-raw) opens them with the table.

The risky tables are listed with their reasons. A raw query over a risky table is refused on
the platforms shown for it unless an opening serves it: a person opened the table for a set of
the caller. A table that is safe on no platform is in a set only when it was opened for it.`,
	Args: cobra.NoArgs,
	RunE: runQuerySetKinds,
}

var querySetCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a query set",
	Long: `Create a query set from flags, a YAML file (--file), or both; a flag overrides the file.
The file holds name, description, tenant_id, fact_kinds, tables and allow_raw. A fact kind
needs all of its tables in the set ('cfg query-set kinds' lists them).

Examples:
  cfg query-set create --name helpdesk --fact-kind os,uptime --table uptime
  cfg query-set create --file helpdesk.yaml`,
	Args: cobra.NoArgs,
	RunE: runQuerySetCreate,
}

var querySetUpdateCmd = &cobra.Command{
	Use:   "update <id>",
	Short: "Change a query set",
	Long: `Change a query set. cfg reads the set, applies --file and then the flags that are
given, and sends the whole set with the version it read, so a change made by someone else
in between is refused. --fact-kind and --table replace their list.

Examples:
  cfg query-set update 6f1c2d9e --table uptime,processes --fact-kind uptime,processes
  cfg query-set update 6f1c2d9e --file helpdesk.yaml`,
	Args: cobra.ExactArgs(1),
	RunE: runQuerySetUpdate,
}

var querySetDeleteCmd = &cobra.Command{
	Use:   "delete <id>",
	Short: "Delete a query set that no role and no account uses",
	Args:  cobra.ExactArgs(1),
	RunE:  runQuerySetDelete,
}

var roleSetQuerySetCmd = &cobra.Command{
	Use:   "set-query-set <role-id>",
	Short: "Set the query set of an RBAC role",
	Long: `Set the query set of the RBAC role <role-id> (PUT /api/v1/rbac/roles/{id}/query-set,
which needs rbac:update-role and takes a presence tap). Only the set changes: a permission
change made at the same time is kept. The set is a shipped set or a custom set of the role's
tenant or of a tenant above it. System roles cannot be changed.

POST /api/v1/query enforces the fact kinds of the set.

--justification is required (10 to 1000 plain-text characters).

Example:
  cfg role set-query-set 6f1c2d9e-role --query-set agent-default --justification "helpdesk rollout"`,
	Args: cobra.ExactArgs(1),
	RunE: runRoleSetQuerySet,
}

var roleSetQueryLimitCmd = &cobra.Command{
	Use:   "set-query-limit <role-id>",
	Short: "Set the question limit of an RBAC role",
	Long: `Set the query limit of the RBAC role <role-id>: the number of questions one holder of the
role may ask in a minute, 1 to 6000 (PUT /api/v1/rbac/roles/{id}/query-limit, which needs
rbac:update-role and takes a presence tap). Only the limit changes. System roles cannot be
changed.

'cfg query' (POST /api/v1/query) counts the questions and enforces the limit.

--justification is required (10 to 1000 plain-text characters).

Example:
  cfg role set-query-limit 6f1c2d9e-role --per-minute 120 --justification "helpdesk rollout"`,
	Args: cobra.ExactArgs(1),
	RunE: runRoleSetQueryLimit,
}

// querySetCommands are the commands that reach the controller.
func querySetCommands() []*cobra.Command {
	return []*cobra.Command{querySetListCmd, querySetShowCmd, querySetKindsCmd, querySetCreateCmd,
		querySetUpdateCmd, querySetDeleteCmd, roleSetQuerySetCmd,
		roleSetQueryLimitCmd}
}

func init() {
	for _, c := range querySetCommands() {
		c.Flags().StringVar(&roleURL, "url", "", "Controller API URL (env: CFGMS_API_URL)")
		c.Flags().BoolVar(&roleTLSInsecure, "tls-insecure", false, "Skip TLS verification (env: CFGMS_TLS_INSECURE)")
		c.Flags().StringVar(&roleServerName, "server-name", "", "Override TLS server name for certificate verification")
	}
	for _, c := range []*cobra.Command{querySetCreateCmd, querySetUpdateCmd} {
		flags := c.Flags()
		flags.StringVar(&querySetName, "name", "", "Name of the set")
		flags.StringVar(&querySetDescription, "description", "", "Description of the set")
		flags.StringSliceVar(&querySetFactKinds, "fact-kind", nil, "Fact kinds, comma-separated or repeated")
		flags.StringSliceVar(&querySetTables, "table", nil, "osquery tables, comma-separated or repeated")
		flags.BoolVar(&querySetAllowRaw, "allow-raw", false, "Allow raw queries, for people and agent accounts alike (API keys and scripts may not write one)")
		flags.StringVarP(&querySetFilePath, "file", "f", "", "YAML file with the set")
	}
	querySetCreateCmd.Flags().StringVar(&querySetTenant, "tenant", "", "Tenant that owns the set (default: your own)")
	roleSetQuerySetCmd.Flags().StringVar(&roleQuerySetID, "query-set", "", "ID of the query set (required)")
	roleSetQueryLimitCmd.Flags().Int32Var(&roleQueryLimit, "per-minute", 0,
		"Questions one holder of the role may ask in a minute, 1 to 6000 (required)")
	for _, c := range []*cobra.Command{roleSetQuerySetCmd, roleSetQueryLimitCmd} {
		c.Flags().StringVar(&roleSettingJustification, "justification", "",
			"Why the change is made, 10 to 1000 plain-text characters, sent as X-Justification (required)")
	}

	querySetCmd.AddCommand(querySetListCmd, querySetShowCmd, querySetKindsCmd, querySetCreateCmd,
		querySetUpdateCmd, querySetDeleteCmd)
	rootCmd.AddCommand(querySetCmd)
	roleCmd.AddCommand(roleSetQuerySetCmd, roleSetQueryLimitCmd)
}

// querySetClient is the client of the query set commands.
func querySetClient() (*APIClient, error) {
	client, err := getRoleClient()
	if err != nil {
		return nil, fmt.Errorf("failed to create API client: %w", err)
	}
	return client, nil
}

// querySetCall sends one request and returns the body of a want answer; any
// other answer is the controller's text made safe for the terminal.
func querySetCall(ctx context.Context, client *APIClient, method, path string, body any, want int, action string) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}
	resp, err := client.doRequest(ctx, method, path, reader)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", action, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != want {
		return nil, crossingError(resp, action)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("%s: failed to read the response: %w", action, err)
	}
	return raw, nil
}

func querySetPath(id string) string { return querySetsPath + "/" + url.PathEscape(id) }

// getQuerySet reads one set.
func getQuerySet(ctx context.Context, client *APIClient, id string) (apiQuerySet, []byte, error) {
	var set apiQuerySet
	raw, err := querySetCall(ctx, client, http.MethodGet, querySetPath(id), nil, http.StatusOK, "failed to read the query set")
	if err != nil {
		return set, nil, err
	}
	return set, raw, decodeAccountData(bytes.NewReader(raw), &set)
}

func runQuerySetList(cmd *cobra.Command, _ []string) error {
	client, err := querySetClient()
	if err != nil {
		return err
	}
	raw, err := querySetCall(cmd.Context(), client, http.MethodGet, querySetsPath, nil, http.StatusOK, "failed to list query sets")
	if err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, raw)
	}
	var sets []apiQuerySet
	if err := decodeAccountData(bytes.NewReader(raw), &sets); err != nil {
		return err
	}
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ID\tNAME\tTENANT\tREAD-ONLY\tRAW\tKINDS\tTABLES")
	for _, set := range sets {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%t\t%t\t%d\t%d\n", triggerText(set.ID), triggerText(set.Name),
			triggerCell(set.TenantID), set.ReadOnly, set.AllowRaw, len(set.FactKinds), len(set.Tables))
	}
	return w.Flush()
}

// printQuerySet prints one set, or the controller's JSON with --output json.
func printQuerySet(cmd *cobra.Command, raw []byte) error {
	if automationJSON() {
		return printAutomationJSON(cmd, raw)
	}
	var set apiQuerySet
	if err := decodeAccountData(bytes.NewReader(raw), &set); err != nil {
		return err
	}
	list := func(names []string) string { return triggerCell(strings.Join(names, ", ")) }
	version := "" // the controller does not name it for a set of a tenant above
	if set.Version > 0 {
		version = strconv.FormatInt(set.Version, 10)
	}
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	for _, row := range [][2]string{
		{"ID", triggerText(set.ID)},
		{"Name", triggerText(set.Name)},
		{"Tenant", triggerCell(set.TenantID)},
		{"Description", triggerCell(set.Description)},
		{"Read-only", strconv.FormatBool(set.ReadOnly)},
		{"Raw queries", strconv.FormatBool(set.AllowRaw)},
		{"Version", triggerCell(version)},
		{"Fact kinds", list(set.FactKinds)},
		{"Tables", list(set.Tables)},
	} {
		_, _ = fmt.Fprintf(w, "%s:\t%s\n", row[0], row[1])
	}
	return w.Flush()
}

func runQuerySetShow(cmd *cobra.Command, args []string) error {
	client, err := querySetClient()
	if err != nil {
		return err
	}
	_, raw, err := getQuerySet(cmd.Context(), client, args[0])
	if err != nil {
		return err
	}
	return printQuerySet(cmd, raw)
}

func runQuerySetKinds(cmd *cobra.Command, _ []string) error {
	client, err := querySetClient()
	if err != nil {
		return err
	}
	raw, err := querySetCall(cmd.Context(), client, http.MethodGet, querySetsPath+"/kinds", nil, http.StatusOK,
		"failed to list the fact kinds")
	if err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, raw)
	}
	var catalog struct {
		Kinds []struct {
			Name, Source, Description string
			Tables, Platforms         []string
			Private                   bool
		} `json:"kinds"`
		Tables []struct {
			Name             string
			Minimal, Private bool
			CommandLines     bool `json:"command_lines"`
			Platforms        []string
		} `json:"tables"`
		RiskyTables []struct {
			Name  string
			Risks []struct {
				Platforms []string
				Reason    string
			}
		} `json:"risky_tables"`
	}
	if err := decodeAccountData(bytes.NewReader(raw), &catalog); err != nil {
		return err
	}
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "FACT KIND\tSOURCE\tPRIVATE\tPLATFORMS\tTABLES\tDESCRIPTION")
	for _, kind := range catalog.Kinds {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%t\t%s\t%s\t%s\n", triggerText(kind.Name), triggerText(kind.Source), kind.Private,
			triggerCell(strings.Join(kind.Platforms, ",")), triggerCell(strings.Join(kind.Tables, ",")),
			triggerText(kind.Description))
	}
	_, _ = fmt.Fprintln(w, "\t\t\t\t\t")
	_, _ = fmt.Fprintln(w, "TABLE\tMINIMAL\tPRIVATE\tCOMMAND LINES\tPLATFORMS")
	for _, table := range catalog.Tables {
		_, _ = fmt.Fprintf(w, "%s\t%t\t%t\t%t\t%s\n", triggerText(table.Name), table.Minimal, table.Private, table.CommandLines,
			triggerCell(strings.Join(table.Platforms, ",")))
	}
	_, _ = fmt.Fprintln(w, "\t\t")
	_, _ = fmt.Fprintln(w, "RISKY TABLE\tRISKY ON\tREASON")
	for _, table := range catalog.RiskyTables {
		for _, risk := range table.Risks {
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", triggerText(table.Name), triggerCell(strings.Join(risk.Platforms, ",")),
				triggerText(risk.Reason))
		}
	}
	_, _ = fmt.Fprintln(w, "A raw query over a risky table is refused on the RISKY ON platforms unless a usable opening serves it (see --help).")
	return w.Flush()
}

// readQuerySetFile reads --file; without the flag every field is absent.
func readQuerySetFile() (querySetFile, error) {
	var file querySetFile
	if querySetFilePath == "" {
		return file, nil
	}
	// #nosec G304 -- an explicit local CLI flag naming the operator's own file
	raw, err := os.ReadFile(querySetFilePath)
	if err != nil {
		return file, fmt.Errorf("failed to read file %q: %w", querySetFilePath, err)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return file, fmt.Errorf("failed to parse query set YAML: %w", err)
	}
	return file, nil
}

// override sets *value when the file holds the field.
func override[T any](value *T, field *T) {
	if field != nil {
		*value = *field
	}
}

// applyQuerySetInput applies --file and then the flags that were given to body.
func applyQuerySetInput(flags *pflag.FlagSet, body *apiQuerySetBody) error {
	file, err := readQuerySetFile()
	if err != nil {
		return err
	}
	override(&body.TenantID, file.TenantID)
	override(&body.Name, file.Name)
	override(&body.Description, file.Description)
	override(&body.FactKinds, file.FactKinds)
	override(&body.Tables, file.Tables)
	override(&body.AllowRaw, file.AllowRaw)
	given := func(name string) bool { return flags.Changed(name) }
	if given("name") {
		body.Name = querySetName
	}
	if given("description") {
		body.Description = querySetDescription
	}
	if given("fact-kind") {
		body.FactKinds = querySetFactKinds
	}
	if given("table") {
		body.Tables = querySetTables
	}
	if given("allow-raw") {
		body.AllowRaw = querySetAllowRaw
	}
	if given("tenant") {
		body.TenantID = querySetTenant
	}
	return nil
}

func runQuerySetCreate(cmd *cobra.Command, _ []string) error {
	var body apiQuerySetBody
	if err := applyQuerySetInput(cmd.Flags(), &body); err != nil {
		return err
	}
	if body.Name == "" {
		return errors.New("a name is required (--name or name in --file); nothing was sent")
	}
	client, err := querySetClient()
	if err != nil {
		return err
	}
	raw, err := querySetCall(cmd.Context(), client, http.MethodPost, querySetsPath, body, http.StatusCreated,
		"failed to create the query set")
	if err != nil {
		return err
	}
	return printQuerySet(cmd, raw)
}

func runQuerySetUpdate(cmd *cobra.Command, args []string) error {
	client, err := querySetClient()
	if err != nil {
		return err
	}
	current, _, err := getQuerySet(cmd.Context(), client, args[0])
	if err != nil {
		return err
	}
	body := apiQuerySetBody{
		Name: current.Name, Description: current.Description, FactKinds: current.FactKinds,
		Tables: current.Tables, AllowRaw: current.AllowRaw, Version: current.Version,
	}
	if err := applyQuerySetInput(cmd.Flags(), &body); err != nil {
		return err
	}
	raw, err := querySetCall(cmd.Context(), client, http.MethodPut, querySetPath(args[0]), body, http.StatusOK,
		"failed to change the query set")
	if err != nil {
		return err
	}
	return printQuerySet(cmd, raw)
}

func runQuerySetDelete(cmd *cobra.Command, args []string) error {
	client, err := querySetClient()
	if err != nil {
		return err
	}
	raw, err := querySetCall(cmd.Context(), client, http.MethodDelete, querySetPath(args[0]), nil, http.StatusOK,
		"failed to delete the query set")
	if err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, raw)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted query set %s\n", triggerText(args[0]))
	return nil
}

func runRoleSetQuerySet(cmd *cobra.Command, args []string) error {
	if roleQuerySetID == "" {
		return errors.New("--query-set is required: the ID of the query set; nothing was sent")
	}
	return sendRoleSetting(cmd, args[0], "query-set", map[string]any{"query_set_id": roleQuerySetID},
		"failed to set the query set of the role",
		fmt.Sprintf("Role %s now uses query set %s", triggerText(args[0]), triggerText(roleQuerySetID)))
}

func runRoleSetQueryLimit(cmd *cobra.Command, args []string) error {
	if !cmd.Flags().Changed("per-minute") {
		return errors.New("--per-minute is required: the questions one holder may ask in a minute; nothing was sent")
	}
	return sendRoleSetting(cmd, args[0], "query-limit", map[string]any{"query_limit": roleQueryLimit},
		"failed to set the query limit of the role",
		fmt.Sprintf("Role %s now has a query limit of %d per minute", triggerText(args[0]), roleQueryLimit))
}

// sendRoleSetting sends PUT /api/v1/rbac/roles/{id}/<setting> with --justification, and
// prints done, or the controller's JSON with --output json.
func sendRoleSetting(cmd *cobra.Command, roleID, setting string, body map[string]any, action, done string) error {
	justification, err := settingJustification()
	if err != nil {
		return err
	}
	client, err := querySetClient()
	if err != nil {
		return err
	}
	path := "/api/v1/rbac/roles/" + url.PathEscape(roleID) + "/" + setting
	return putSetting(cmd, client, justification, path, body, action, done)
}

// settingJustification is --justification of a change of a query setting, under the same
// rule as for cfg role assign and revoke.
func settingJustification() (string, error) {
	roleSubjectJustification = roleSettingJustification
	return roleSubjectJustificationValue()
}

// putSetting sends body with PUT to path with the justification, and prints done, or the
// controller's JSON with --output json.
func putSetting(cmd *cobra.Command, client *APIClient, justification, path string, body map[string]any, action, done string) error {
	ctx, err := withRequestHeader(cmd.Context(), justificationHeader, justification)
	if err != nil {
		return fmt.Errorf("failed to set the justification: %w", err)
	}
	raw, err := querySetCall(ctx, client, http.MethodPut, path, body, http.StatusOK, action)
	if err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, raw)
	}
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), done)
	return nil
}
