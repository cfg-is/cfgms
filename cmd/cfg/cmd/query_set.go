// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package cmd

// Query sets: cfg query-set list, show, kinds, create, update, delete and
// open-table, and cfg role set-query-set. A query set names the fact kinds and
// osquery tables a caller may ask for. The controller stores and manages the sets
// and the set of each role; the query workspace that follows enforces them.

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
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"gopkg.in/yaml.v3"

	"github.com/cfgis/cfgms/pkg/operatorpayload"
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
	// Openings are the risky tables a person opened for the set.
	Openings []apiQuerySetOpening `json:"openings"`
}

// apiQuerySetOpening mirrors api.QuerySetOpeningInfo.
type apiQuerySetOpening struct {
	Table        string     `json:"table"`
	OpenedBy     string     `json:"opened_by"`
	OpenedByName string     `json:"opened_by_name"`
	OpenedAt     *time.Time `json:"opened_at"`
	Usable       bool       `json:"usable"`
	Reason       string     `json:"reason"`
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
	// roleQuerySetID and roleQuerySetJustification are the flags of cfg role set-query-set.
	roleQuerySetID            string
	roleQuerySetJustification string
	// querySetOpenYes is --yes of cfg query-set open-table.
	querySetOpenYes bool
)

var querySetCmd = &cobra.Command{
	Use:   "query-set",
	Short: "Manage the query sets of RBAC roles",
	Long: `Manage query sets. A query set names the fact kinds and osquery tables a caller may
ask for, and whether it allows raw queries. With a set that allows them, a person and an
agent account alike may write a raw query; API keys and scripts may not. Every RBAC role
has one set;
'cfg role set-query-set' changes it. The sets minimal-technician, agent-default and all
are shipped and read-only.

The sets are stored and managed now. They are enforced by the query workspace that
follows: today no query is allowed or refused because of a set.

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
	Short: "List the fact kinds, safe tables and risky tables of query sets",
	Long: `List the fact kinds and safe tables a query set can hold, and the risky tables a person
can open for a set ('cfg query-set open-table') with the reasons and their platforms.
COMMAND LINES marks a table that is not private but shows command lines or script text,
where people put passwords: a set with raw queries (--allow-raw) opens them with the table.`,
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
in between is refused. --fact-kind and --table replace their list. A risky table must be
opened first ('cfg query-set open-table'); a risky table that is left out of --table loses
its opening.

Examples:
  cfg query-set update 6f1c2d9e --table uptime,processes --fact-kind uptime,processes
  cfg query-set update 6f1c2d9e --file helpdesk.yaml`,
	Args: cobra.ExactArgs(1),
	RunE: runQuerySetUpdate,
}

var querySetOpenTableCmd = &cobra.Command{
	Use:   "open-table <set-id> <table>",
	Short: "Open a risky osquery table for a query set with a software authenticator",
	Long: `Open a risky osquery table for a query set. cfg reads the set, prints the table, why it
is risky on which platforms and the name of the set, asks for confirmation and signs the
opening with a software authenticator (POST
/api/v1/rbac/query-sets/{id}/tables/{table}/open/begin and /finish). cfg builds the
signed content itself from the set ID, the tenant of the set and the table of the command,
and signs nothing when the controller asks for other content.

The controller accepts an opening only over a passkey-authenticated web session, so
--authenticator (or CFGMS_AUTHENTICATOR) is required. Its account needs
rbac:open-risky-table for the tenant of the set and rbac:read-query-set. Without a terminal
--yes is required.

Example:
  cfg query-set open-table 6f1c2d9e file --authenticator operator-1`,
	Args: cobra.ExactArgs(2),
	RunE: runQuerySetOpenTable,
}

var querySetDeleteCmd = &cobra.Command{
	Use:   "delete <id>",
	Short: "Delete a query set that no role uses",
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

The set is stored now and enforced by the query workspace that follows.

--justification is required (10 to 1000 plain-text characters).

Example:
  cfg role set-query-set 6f1c2d9e-role --query-set agent-default --justification "helpdesk rollout"`,
	Args: cobra.ExactArgs(1),
	RunE: runRoleSetQuerySet,
}

// querySetCommands are the commands that reach the controller.
func querySetCommands() []*cobra.Command {
	return []*cobra.Command{querySetListCmd, querySetShowCmd, querySetKindsCmd, querySetCreateCmd,
		querySetUpdateCmd, querySetDeleteCmd, querySetOpenTableCmd, roleSetQuerySetCmd}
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
	querySetOpenTableCmd.Flags().BoolVar(&querySetOpenYes, "yes", false, "Open the table without asking")
	querySetCreateCmd.Flags().StringVar(&querySetTenant, "tenant", "", "Tenant that owns the set (default: your own)")
	roleSetQuerySetCmd.Flags().StringVar(&roleQuerySetID, "query-set", "", "ID of the query set (required)")
	roleSetQuerySetCmd.Flags().StringVar(&roleQuerySetJustification, "justification", "",
		"Why the change is made, 10 to 1000 plain-text characters, sent as X-Justification (required)")

	querySetCmd.AddCommand(querySetListCmd, querySetShowCmd, querySetKindsCmd, querySetCreateCmd,
		querySetUpdateCmd, querySetDeleteCmd, querySetOpenTableCmd)
	rootCmd.AddCommand(querySetCmd)
	roleCmd.AddCommand(roleSetQuerySetCmd)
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
	rows := [][2]string{
		{"ID", triggerText(set.ID)},
		{"Name", triggerText(set.Name)},
		{"Tenant", triggerCell(set.TenantID)},
		{"Description", triggerCell(set.Description)},
		{"Read-only", strconv.FormatBool(set.ReadOnly)},
		{"Raw queries", strconv.FormatBool(set.AllowRaw)},
		{"Version", triggerCell(version)},
		{"Fact kinds", list(set.FactKinds)},
		{"Tables", list(set.Tables)},
	}
	for _, opening := range set.Openings {
		rows = append(rows, [2]string{"Opened table", openingText(opening)})
	}
	for _, row := range rows {
		_, _ = fmt.Fprintf(w, "%s:\t%s\n", row[0], row[1])
	}
	return w.Flush()
}

// openingText says who opened a table, when, and whether stewards accept the opening.
// A set of a tenant above the caller's names no person.
func openingText(opening apiQuerySetOpening) string {
	text := triggerText(opening.Table)
	if opening.OpenedBy != "" {
		by := triggerText(opening.OpenedBy)
		if opening.OpenedByName != "" {
			by = triggerText(opening.OpenedByName) + " (" + by + ")"
		}
		text += " by " + by + " at " + triggerTime(opening.OpenedAt)
	}
	if opening.Usable {
		return text + ", usable"
	}
	if opening.Reason == "" {
		return text + ", not usable"
	}
	return text + ", not usable: " + triggerText(opening.Reason)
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
		RiskyTables []apiRiskyTable `json:"risky_tables"`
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
	writeRiskyTables(w, catalog.RiskyTables)
	return w.Flush()
}

// apiTableRisk and apiRiskyTable mirror the risky tables of the catalogue.
type apiTableRisk struct {
	Platforms []string `json:"platforms"`
	Reason    string   `json:"reason"`
}

type apiRiskyTable struct {
	Name     string         `json:"name"`
	Risks    []apiTableRisk `json:"risks"`
	ClosedOn []string       `json:"closed_on"`
}

// writeRiskyTables writes one line for each risk of each risky table.
func writeRiskyTables(w io.Writer, tables []apiRiskyTable) {
	_, _ = fmt.Fprintln(w, "\t\t\t")
	_, _ = fmt.Fprintln(w, "RISKY TABLE\tRISKY ON\tCLOSED ON\tREASON")
	for _, table := range tables {
		for _, risk := range table.Risks {
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", triggerText(table.Name), triggerCell(strings.Join(risk.Platforms, ",")),
				triggerCell(strings.Join(table.ClosedOn, ",")), triggerText(risk.Reason))
		}
	}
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

// errQuerySetOpenNeedsAuthenticator is returned, before any network call, when no
// authenticator is selected.
var errQuerySetOpenNeedsAuthenticator = errors.New(
	"cfg query-set open-table requires --authenticator <name> (or " + authenticatorEnvVar + "): " +
		"the controller accepts the opening of a table only over a passkey-authenticated web session, " +
		"which an mTLS bundle or bearer session token cannot provide")

// querySetOpenBegin is the data of the open/begin answer.
type querySetOpenBegin struct {
	passkeySignBeginResponse
	Table    string         `json:"table"`
	Risks    []apiTableRisk `json:"risks"`
	ClosedOn []string       `json:"closed_on"`
}

// checkOpenTableInput refuses, before any network call, a run that cannot sign or cannot
// ask.
func checkOpenTableInput() error {
	if selectedAuthenticator() == "" {
		return errQuerySetOpenNeedsAuthenticator
	}
	if !querySetOpenYes && !isTerminalFn() {
		return errors.New("there is no terminal to confirm on: use --yes; nothing was signed")
	}
	return nil
}

func runQuerySetOpenTable(cmd *cobra.Command, args []string) error {
	if err := checkOpenTableInput(); err != nil {
		return err
	}
	auth, err := loadSelectedSoftAuthenticator(cmd.Context())
	if err != nil {
		return err
	}
	client, err := querySetClient()
	if err != nil {
		return err
	}
	set, _, err := getQuerySet(cmd.Context(), client, args[0])
	if err != nil {
		return err
	}
	// The set ID and the table are those of the command, not those of an answer.
	want := operatorpayload.TableOpening{TenantID: set.TenantID, QuerySetID: args[0], Table: args[1]}
	path := querySetPath(want.QuerySetID) + "/tables/" + url.PathEscape(want.Table) + "/open/"
	begin, err := beginTableOpening(cmd.Context(), client, path, set.Version, want)
	if err != nil {
		return err
	}
	if err := confirmTableOpening(cmd, begin, set.Name, want.Table); err != nil {
		return err
	}
	assertion, err := auth.Assert(begin.Assertion)
	if err != nil {
		return fmt.Errorf("opening refused by the authenticator: %w", err)
	}
	raw, err := querySetCall(cmd.Context(), client, http.MethodPost, path+"finish", json.RawMessage(assertion),
		http.StatusOK, "failed to open the table")
	if err != nil {
		return err
	}
	return printQuerySet(cmd, raw)
}

// beginTableOpening calls open/begin and refuses an answer that must not be signed.
func beginTableOpening(ctx context.Context, client *APIClient, path string, version int64, want operatorpayload.TableOpening) (*querySetOpenBegin, error) {
	raw, err := querySetCall(ctx, client, http.MethodPost, path+"begin", map[string]int64{"version": version},
		http.StatusOK, "failed to begin the opening")
	if err != nil {
		return nil, err
	}
	var begin querySetOpenBegin
	if err := decodeAccountData(bytes.NewReader(raw), &begin); err != nil {
		return nil, err
	}
	return &begin, checkQuerySetOpenBegin(&begin, want)
}

// checkQuerySetOpenBegin refuses a begin answer that asks for a signature over anything
// else than the opening this command asked for.
func checkQuerySetOpenBegin(begin *querySetOpenBegin, want operatorpayload.TableOpening) error {
	got := begin.Envelope
	expected, err := operatorpayload.TableOpeningEnvelope(want, got.Nonce, got.ExpiresAt)
	if err != nil {
		return fmt.Errorf("refusing to sign: %w", err)
	}
	switch {
	case !bytes.Equal(got.Content, expected.Content):
		return errors.New("refusing to sign: the controller's envelope content differs from the requested opening")
	case got.Shell != expected.Shell:
		return errors.New("refusing to sign: the controller's envelope is not the opening of a table")
	case !slices.Equal(got.Targets, expected.Targets):
		return errors.New("refusing to sign: the controller's envelope targets differ from the tenant of the set")
	case got.ExecutionContext != "":
		return errors.New("refusing to sign: the controller's envelope sets an execution context")
	}
	return checkPasskeyBeginChallenge(&begin.passkeySignBeginResponse)
}

// confirmTableOpening shows what is opened and, without --yes, asks. It writes to
// stderr, so stdout holds the set only.
func confirmTableOpening(cmd *cobra.Command, begin *querySetOpenBegin, setName, table string) error {
	var out strings.Builder
	fmt.Fprintf(&out, "Table:     %s\nQuery set: %s\n", triggerText(table), triggerText(setName))
	for _, risk := range begin.Risks {
		fmt.Fprintf(&out, "Risk on %s: %s\n", triggerText(strings.Join(risk.Platforms, ", ")), triggerText(risk.Reason))
	}
	if len(begin.ClosedOn) > 0 {
		fmt.Fprintf(&out, "Closed on: %s\n", triggerText(strings.Join(begin.ClosedOn, ", ")))
	}
	if !querySetOpenYes {
		fmt.Fprintf(&out, "Open %s for %s? [y/N]: ", triggerText(table), triggerText(setName))
	}
	if _, err := io.WriteString(cmd.ErrOrStderr(), out.String()); err != nil {
		return errors.New("what the opening allows could not be shown; nothing was signed")
	}
	if querySetOpenYes {
		return nil
	}
	var answer string
	_, _ = fmt.Fscanln(cmd.InOrStdin(), &answer)
	if !strings.EqualFold(strings.TrimSpace(answer), "y") {
		return errors.New("aborted; nothing was signed")
	}
	return nil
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
	roleID := args[0]
	if roleQuerySetID == "" {
		return errors.New("--query-set is required: the ID of the query set; nothing was sent")
	}
	// The same rule as for cfg role assign and revoke.
	roleSubjectJustification = roleQuerySetJustification
	justification, err := roleSubjectJustificationValue()
	if err != nil {
		return err
	}
	client, err := querySetClient()
	if err != nil {
		return err
	}
	ctx, err := withRequestHeader(cmd.Context(), justificationHeader, justification)
	if err != nil {
		return fmt.Errorf("failed to set the justification: %w", err)
	}
	path := "/api/v1/rbac/roles/" + url.PathEscape(roleID) + "/query-set"
	raw, err := querySetCall(ctx, client, http.MethodPut, path, map[string]any{"query_set_id": roleQuerySetID},
		http.StatusOK, "failed to set the query set of the role")
	if err != nil {
		return err
	}
	if automationJSON() {
		return printAutomationJSON(cmd, raw)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Role %s now uses query set %s\n", triggerText(roleID), triggerText(roleQuerySetID))
	return nil
}
