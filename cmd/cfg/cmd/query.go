// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package cmd

// Questions about the fleet: cfg query kinds, cfg query <kind> and cfg query raw. A
// question names a fact kind and filters, or is a raw query in SQL; the controller picks
// the source and answers with one entry for each device.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/spf13/cobra"
	xunicode "golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

var (
	queryURL         string
	queryTLSInsecure bool
	queryServerName  string
	querySelector    string
	queryDevices     []string
	queryWithin      string
	queryWhere       []string
	queryJSON        bool
)

// queryOperators names the operators of --where in help and messages. The controller
// decides which it accepts; 'cfg query kinds' lists them as it reports them.
const queryOperators = "equals, not_equals, contains, starts_with, greater, less"

const whereForm = `"<column> <operator> <value>"`

var queryCmd = &cobra.Command{
	Use:   "query <kind>",
	Short: "Ask a question about the fleet",
	Long: `Ask a question about the fleet: a kind of fact with filters. 'cfg query kinds' lists the
kinds your query sets allow in your own tenant and their columns. The controller picks the
source by the kind: stored facts come from the DNA and tags it holds, and no device is
contacted; live facts are asked of the connected devices. A mixed kind, such as software, is
live on some platforms and stored on others. Notes of the controller follow the first line.
'cfg query raw' asks a query in SQL.

Name the devices with exactly one of:

  --selector <fleet selector>
  --device <id>                  repeatable
  --within <file>                the devices with rows of an earlier answer saved
                                 with --json; - reads standard input

--where ` + whereForm + ` keeps the rows that match and is repeatable. The operators are
` + queryOperators + `.
greater and less take a column of numbers or versions, and compare versions part by part
(1.10 is greater than 1.9).

A question needs a strong sign-in and no presence tap: an admin bundle (--bundle) or a
session opened with --authenticator. A stored 'cfg login' session can list the kinds and
cannot ask.

The first line is the summary of the answer. One table holds the rows of all devices,
with the age of the facts of each device. The blocks after it list the devices that
answered in part or with no matching rows, and those that gave no facts.

Examples:
  cfg query os --selector all --where "name contains linux"
  cfg query services --selector acme/all --json > a.json
  cfg query processes --within a.json --where "name equals sshd"`,
	Args: cobra.ExactArgs(1),
	RunE: runQuery,
}

var queryRawCmd = &cobra.Command{
	Use:   "raw <sql>",
	Short: "Ask a raw query in SQL about the fleet",
	Long: `Ask the connected devices one SELECT over the tables that your query sets allow in raw
queries. 'cfg query kinds' lists those of your own tenant and their columns. - in place of the SQL reads
it from standard input.

Name the devices with exactly one of --selector, --device and --within, as for
'cfg query <kind>'. A raw query takes no --where: write the condition in the SQL. The
output is that of 'cfg query <kind>'.

Examples:
  cfg query raw "SELECT name, version FROM os_version" --selector all
  cfg query raw - --within a.json < query.sql`,
	Args: cobra.ExactArgs(1),
	RunE: runQueryRaw,
}

var queryKindsCmd = &cobra.Command{
	Use:   "kinds",
	Short: "List the kinds of fact you may ask for",
	Long: `List the kinds of fact your query sets allow in your own tenant, with the source of each, the
platforms of each live and mixed kind, its columns and the filter operators. Then say
whether raw queries are allowed there and, when they are, list their tables with platforms and columns.

Example:
  cfg query kinds`,
	Args: cobra.NoArgs,
	RunE: runQueryKinds,
}

func init() {
	for _, c := range []*cobra.Command{queryCmd, queryRawCmd, queryKindsCmd} {
		c.Flags().StringVar(&queryURL, "url", "", "Controller API URL (env: CFGMS_API_URL)")
		c.Flags().BoolVar(&queryTLSInsecure, "tls-insecure", false, "Skip TLS verification (env: CFGMS_TLS_INSECURE)")
		c.Flags().StringVar(&queryServerName, "server-name", "", "Override TLS server name for certificate verification")
		c.Flags().BoolVar(&queryJSON, "json", false, "Print the answer of the controller as JSON")
	}
	for _, c := range []*cobra.Command{queryCmd, queryRawCmd} {
		c.Flags().StringVar(&querySelector, "selector", "", "Fleet selector choosing the devices")
		c.Flags().StringArrayVar(&queryDevices, "device", nil, "Device id (repeatable)")
		c.Flags().StringVar(&queryWithin, "within", "", "Ask the devices with rows of a saved answer; - reads standard input")
		c.Flags().StringArrayVar(&queryWhere, "where", nil, "Filter as "+whereForm+" (repeatable)")
	}
	// A raw query takes --where only to say why it is refused.
	_ = queryRawCmd.Flags().MarkHidden("where")

	queryCmd.AddCommand(queryRawCmd, queryKindsCmd)
	rootCmd.AddCommand(queryCmd)
}

// getQueryClient returns the API client of the query commands.
func getQueryClient() (*APIClient, error) {
	apiURL := queryURL
	if apiURL == "" {
		apiURL = os.Getenv("CFGMS_API_URL")
	}
	tlsInsecure := queryTLSInsecure || os.Getenv("CFGMS_TLS_INSECURE") == "true"
	client, err := requireSessionOrBundleClient(apiURL, tlsInsecure, queryServerName)
	if err != nil {
		return nil, fmt.Errorf("failed to create API client: %w", err)
	}
	return client, nil
}

func runQueryKinds(cmd *cobra.Command, _ []string) error {
	client, err := getQueryClient()
	if err != nil {
		return err
	}
	kinds, raw, err := client.FleetQueryKinds(context.Background())
	if err != nil {
		return err
	}
	if queryJSON {
		return printQueryJSON(cmd.OutOrStdout(), raw)
	}
	return printQueryKinds(cmd.OutOrStdout(), kinds)
}

func printQueryKinds(out io.Writer, kinds *FleetKinds) error {
	if len(kinds.Kinds) == 0 {
		_, _ = fmt.Fprintln(out, "Your query sets allow no kind of question in your own tenant.")
	} else {
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "NAME\tSOURCE\tPLATFORMS\tCOLUMNS")
		for _, k := range kinds.Kinds {
			columns := make([]string, len(k.Columns))
			for i, c := range k.Columns {
				columns[i] = c.Name
				if c.Order != "" {
					columns[i] += " (" + c.Order + ")"
				}
			}
			platforms := "-"
			if len(k.Platforms) > 0 {
				platforms = strings.Join(k.Platforms, ", ")
			}
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", escapeControl(k.Name), escapeControl(k.Source),
				escapeControl(platforms), escapeControl(strings.Join(columns, ", ")))
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(out, "Operators: %s\n", escapeControl(strings.Join(kinds.Operators, ", "))); err != nil {
		return err
	}
	return printRawTables(out, kinds)
}

// printRawTables says whether raw queries are allowed and lists their tables.
func printRawTables(out io.Writer, kinds *FleetKinds) error {
	if !kinds.Raw {
		_, err := fmt.Fprintln(out, "Raw queries: not allowed")
		return err
	}
	_, _ = fmt.Fprintln(out, "Raw queries: allowed")
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "TABLE\tPLATFORMS\tCOLUMNS")
	for _, t := range kinds.RawTables {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", escapeControl(t.Name),
			escapeControl(strings.Join(t.Platforms, ", ")), escapeControl(strings.Join(t.Columns, ", ")))
	}
	return w.Flush()
}

// parseWhere splits "<column> <operator> <value>" at the first two runs of spaces. The
// value may hold spaces and may be empty.
func parseWhere(expr string) (FleetFilter, error) {
	column, rest, _ := strings.Cut(strings.TrimLeft(expr, " "), " ")
	op, value, _ := strings.Cut(strings.TrimLeft(rest, " "), " ")
	if column == "" || op == "" {
		return FleetFilter{}, fmt.Errorf("invalid --where %q: give %s, with one of the operators %s",
			expr, whereForm, queryOperators)
	}
	return FleetFilter{Column: column, Op: op, Value: strings.TrimLeft(value, " ")}, nil
}

// readInput reads the text of the file at path, or of standard input for -, as UTF-8.
func readInput(cmd *cobra.Command, path string) ([]byte, error) {
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(cmd.InOrStdin())
	} else {
		raw, err = os.ReadFile(path) // #nosec G304 -- the file the operator named
	}
	if err == nil {
		// Windows PowerShell 5.1 writes redirected output as UTF-16 with a byte order mark.
		raw, _, err = transform.Bytes(xunicode.BOMOverride(transform.Nop), raw)
	}
	return raw, err
}

// devicesWithRows reads a saved answer and returns the ids of its devices with rows.
func devicesWithRows(cmd *cobra.Command, path string) ([]string, error) {
	raw, err := readInput(cmd, path)
	if err != nil {
		return nil, fmt.Errorf("--within: cannot read the answer: %w", err)
	}
	notAnAnswer := fmt.Errorf("--within %s: this is not an answer that 'cfg query <kind> --json' saved", escapeControl(path))
	var answer FleetAnswer
	if json.Unmarshal(raw, &answer) != nil || answer.Kind == "" || answer.Devices == nil {
		return nil, notAnAnswer
	}
	var ids []string
	for _, d := range answer.Devices {
		if d.DeviceID == "" {
			return nil, notAnAnswer
		}
		if len(d.Rows) > 0 {
			ids = append(ids, d.DeviceID)
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("--within %s: no device in this answer has rows, so there is nothing to ask", escapeControl(path))
	}
	return ids, nil
}

// checkOneTarget refuses anything but exactly one target flag.
func checkOneTarget(cmd *cobra.Command) error {
	targets := 0
	for _, name := range []string{"selector", "device", "within"} {
		if cmd.Flags().Changed(name) {
			targets++
		}
	}
	if targets != 1 {
		return errors.New("name the devices with exactly one of --selector, --device and --within")
	}
	return nil
}

// queryRequest builds the question of the flags.
func queryRequest(cmd *cobra.Command, kind string) (FleetQueryRequest, error) {
	req := FleetQueryRequest{Kind: kind}
	if err := checkOneTarget(cmd); err != nil {
		return req, err
	}
	for _, expr := range queryWhere {
		filter, err := parseWhere(expr)
		if err != nil {
			return req, err
		}
		req.Filters = append(req.Filters, filter)
	}
	return req, setQueryTarget(cmd, &req.FleetTarget)
}

// rawQueryRequest builds the raw query of text, which is the SQL or - for standard input.
func rawQueryRequest(cmd *cobra.Command, text string) (FleetRawQueryRequest, error) {
	req := FleetRawQueryRequest{SQL: text}
	if cmd.Flags().Changed("where") {
		return req, errors.New("--where does not apply to a raw query: write the condition in the WHERE clause of the SQL")
	}
	if err := checkOneTarget(cmd); err != nil {
		return req, err
	}
	if text == "-" {
		if queryWithin == "-" {
			return req, errors.New("standard input is read once: give the SQL or the answer of --within in another way")
		}
		sql, err := readInput(cmd, text)
		if err != nil {
			return req, fmt.Errorf("cannot read the SQL: %w", err)
		}
		req.SQL = string(sql)
	}
	if strings.TrimSpace(req.SQL) == "" {
		return req, errors.New("the SQL must not be empty")
	}
	return req, setQueryTarget(cmd, &req.FleetTarget)
}

// setQueryTarget fills the devices or the selector of target from the one target flag given.
func setQueryTarget(cmd *cobra.Command, target *FleetTarget) error {
	switch {
	case cmd.Flags().Changed("within"):
		ids, err := devicesWithRows(cmd, queryWithin)
		target.Devices = ids
		return err
	case cmd.Flags().Changed("device"):
		for _, id := range queryDevices {
			if strings.TrimSpace(id) == "" {
				return errors.New("--device must not be empty")
			}
		}
		target.Devices = queryDevices
	default:
		if strings.TrimSpace(querySelector) == "" {
			return errors.New("--selector must not be empty")
		}
		target.Selector = querySelector
	}
	return nil
}

func runQuery(cmd *cobra.Command, args []string) error {
	req, err := queryRequest(cmd, args[0])
	if err != nil {
		return err
	}
	return askFleet(cmd, req, (*APIClient).FleetQuery)
}

func runQueryRaw(cmd *cobra.Command, args []string) error {
	req, err := rawQueryRequest(cmd, args[0])
	if err != nil {
		return err
	}
	return askFleet(cmd, req, (*APIClient).FleetRawQuery)
}

// askFleet sends one question with ask and prints the answer.
func askFleet[Q any](cmd *cobra.Command, question Q,
	ask func(*APIClient, context.Context, Q) (*FleetAnswer, json.RawMessage, error),
) error {
	client, err := getQueryClient()
	if err != nil {
		return err
	}
	answer, raw, err := ask(client, context.Background(), question)
	if err != nil {
		return err
	}
	if queryJSON {
		return printQueryJSON(cmd.OutOrStdout(), raw)
	}
	return printQueryAnswer(cmd.OutOrStdout(), answer)
}

// printQueryJSON prints the data of the controller. Text in it came from devices, so
// DEL, the C1 controls and the format characters are written as \u escapes: the data
// stays the same and none of them reaches the terminal. JSON has the C0 controls escaped
// already, and outside a string it holds ASCII only.
func printQueryJSON(out io.Writer, raw json.RawMessage) error {
	var indented bytes.Buffer
	if err := json.Indent(&indented, raw, "", "  "); err != nil {
		return fmt.Errorf("failed to read the answer of the controller: %w", err)
	}
	var b strings.Builder
	for _, r := range indented.String() {
		switch {
		case r < 0x7f || !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r):
			b.WriteRune(r)
		case r > 0xffff:
			high, low := utf16.EncodeRune(r)
			fmt.Fprintf(&b, "\\u%04x\\u%04x", high, low)
		default:
			fmt.Fprintf(&b, "\\u%04x", r)
		}
	}
	_, err := fmt.Fprintln(out, strings.TrimRight(b.String(), "\n"))
	return err
}

// The outcomes of a device as the controller reports them.
const (
	outcomeAnswered     = "answered"
	outcomePartial      = "partial"
	outcomeNotReached   = "not_reached"
	outcomeNotAvailable = "not_available"
	outcomeNoData       = "no_data"
	outcomeFailed       = "failed"
	outcomeRefused      = "refused"
)

// sourceMixed is the source of an answer whose devices do not all have the same one.
const sourceMixed = "mixed"

func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// outcomeCounts are the non-zero counts by outcome, with the devices with rows beside the
// answered ones when withRows is set.
func outcomeCounts(s FleetSummary, withRows bool) []string {
	var parts []string
	for _, c := range []struct {
		n     int
		label string
	}{
		{s.Answered, "answered"}, {s.Partial, "partial"}, {s.NotReached, "not reached"},
		{s.NotAvailable, "not available"}, {s.NoData, "no data"}, {s.Failed, "failed"}, {s.Refused, "refused"},
	} {
		if c.n == 0 {
			continue
		}
		part := fmt.Sprintf("%d %s", c.n, c.label)
		if c.label == "answered" && withRows {
			part += fmt.Sprintf(" (%d with rows)", s.WithRows)
		}
		parts = append(parts, part)
	}
	return parts
}

// querySummaryLine is the first output line: the non-zero counts of the controller, the
// source and the time.
func querySummaryLine(a *FleetAnswer) string {
	s := a.Summary
	// The rows are named beside the answered devices when no other device can hold them.
	rowsBesideAnswered := s.WithRows > 0 && s.Partial == 0 && s.Answered > 0
	parts := outcomeCounts(s, rowsBesideAnswered)
	line := countOf(s.Devices, "device", "devices")
	if len(parts) > 0 {
		line += ": " + strings.Join(parts, ", ")
	}
	if s.WithRows > 0 && !rowsBesideAnswered {
		line += fmt.Sprintf("; %d with rows", s.WithRows)
	}
	line += fmt.Sprintf(". Source: %s. Asked at %s.", escapeControl(a.Source), formatQueryTime(a.AskedAt))
	if s.UnknownIDs > 0 {
		line += " " + countOf(s.UnknownIDs, "id", "ids") + " named no device."
	}
	return line
}

// formatQueryTime renders t in UTC, RFC 3339, second precision.
func formatQueryTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// compactAge renders d as a floor-unit age: seconds under a minute, minutes under an
// hour, hours under a day, otherwise days (e.g. 23m, 2d).
func compactAge(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int64(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int64(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int64(d/time.Hour))
	default:
		return fmt.Sprintf("%dd", int64(d/(24*time.Hour)))
	}
}

// factAge is the age of the facts of a device at the time of the question. A live answer
// comes after the question was asked; its age is 0.
func factAge(observed *time.Time, askedAt time.Time) string {
	if observed == nil || observed.IsZero() {
		return "time unknown"
	}
	return compactAge(max(0, askedAt.Sub(*observed))) + " ago"
}

// lastSeenText says when a device that was not reached last checked in.
func lastSeenText(lastSeen *time.Time, askedAt time.Time) string {
	if lastSeen == nil || lastSeen.IsZero() {
		return "no check-in recorded"
	}
	desc := "last seen " + formatQueryTime(*lastSeen)
	if age := askedAt.Sub(*lastSeen); age >= 0 {
		desc += " (" + compactAge(age) + " before the question)"
	}
	return desc
}

// cellText is a value from a device as one table cell.
func cellText(s, empty string) string {
	if s == "" {
		return empty
	}
	return escapeControl(s)
}

// notComparedText says how many rows of a device greater or less could not compare.
func notComparedText(n int) string {
	return countOf(n, "row", "rows") + " could not be compared"
}

// notComparedLine is the sentence of the summary about the rows that were not compared.
func notComparedLine(n int) string {
	if n == 1 {
		return notComparedText(n) + ", because its version or number is in no known order. It is not shown."
	}
	return notComparedText(n) + ", because their version or number is in no known order. They are not shown."
}

// groupNotCompared is the block of the answered devices that have rows and also rows that
// were not compared.
const groupNotCompared = "not_compared"

// queryGroup is one block after the table: the devices of one outcome.
type queryGroup struct {
	title, outcome string
	detail         func(FleetDevice) string
}

// queryGroups are the blocks in the order they are printed.
func queryGroups(askedAt time.Time) []queryGroup {
	age := func(d FleetDevice) string { return factAge(d.ObservedAt, askedAt) }
	reason := func(d FleetDevice) string { return cellText(d.Reason, "no reason given") }
	// reasonAndAge also gives the age when the device has no line in the table.
	reasonAndAge := func(d FleetDevice) string {
		if len(d.Rows) > 0 {
			return reason(d)
		}
		return reason(d) + " (facts: " + age(d) + ")"
	}
	// withNotCompared adds the rows of a device that were not compared to its detail.
	withNotCompared := func(detail string, d FleetDevice) string {
		if d.NotCompared <= 0 {
			return detail
		}
		return detail + "; " + notComparedText(d.NotCompared)
	}
	return []queryGroup{
		{"PARTIAL", outcomePartial, func(d FleetDevice) string { return withNotCompared(reasonAndAge(d), d) }},
		{"ANSWERED, ROWS NOT COMPARED", groupNotCompared, func(d FleetDevice) string { return notComparedText(d.NotCompared) }},
		{"ANSWERED, NO MATCHING ROWS", outcomeAnswered, func(d FleetDevice) string {
			if d.NotCompared <= 0 {
				return age(d)
			}
			return withNotCompared(age(d)+"; no matching rows", d)
		}},
		{"NOT REACHED", outcomeNotReached, func(d FleetDevice) string {
			if d.Reason == "" {
				return lastSeenText(d.LastSeen, askedAt)
			}
			return lastSeenText(d.LastSeen, askedAt) + "; " + escapeControl(d.Reason)
		}},
		{"FAILED", outcomeFailed, reason},
		{"NO DATA", outcomeNoData, func(FleetDevice) string { return "" }},
		{"NOT AVAILABLE", outcomeNotAvailable, reason},
		{"REFUSED", outcomeRefused, reason},
	}
}

// groupOf is the block of a device, "" for an answered device with rows and all of them
// compared: the table says all about it. An outcome this command does not know is failed, as the controller
// counts it.
func groupOf(d FleetDevice) string {
	switch d.Outcome {
	case outcomeAnswered:
		if len(d.Rows) == 0 {
			return outcomeAnswered
		}
		if d.NotCompared > 0 {
			return groupNotCompared
		}
		return ""
	case outcomePartial, outcomeNotReached, outcomeNotAvailable, outcomeNoData, outcomeRefused:
		return d.Outcome
	}
	return outcomeFailed
}

// printQueryAnswer prints the summary, the rows that were not compared, the notes of the controller, one table of all rows and one block for each
// group of devices that the table does not say all about.
func printQueryAnswer(out io.Writer, a *FleetAnswer) error {
	_, _ = fmt.Fprintln(out, querySummaryLine(a))
	if n := a.Summary.NotCompared; n > 0 {
		_, _ = fmt.Fprintln(out, notComparedLine(n))
	}
	for _, note := range a.Notes {
		_, _ = fmt.Fprintln(out, escapeControl(note))
	}
	if err := printQueryRows(out, a); err != nil {
		return err
	}
	members := make(map[string][]FleetDevice)
	for _, d := range a.Devices {
		members[groupOf(d)] = append(members[groupOf(d)], d)
	}
	for _, g := range queryGroups(a.AskedAt) {
		// These groups have facts of a device, so a mixed answer says where they are from.
		withSource := a.Source == sourceMixed && (g.outcome == outcomeAnswered || g.outcome == outcomePartial)
		if err := printQueryGroup(out, g, members[g.outcome], withSource); err != nil {
			return err
		}
	}
	return nil
}

func printQueryGroup(out io.Writer, g queryGroup, members []FleetDevice, withSource bool) error {
	if len(members) == 0 {
		return nil
	}
	_, _ = fmt.Fprintf(out, "\n%s (%d)\n", g.title, len(members))
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, d := range members {
		line := "  " + cellText(d.Hostname, "-") + "\t" + cellText(d.DeviceID, "-")
		if withSource {
			line += "\t" + cellText(d.Source, "-")
		}
		if detail := g.detail(d); detail != "" {
			line += "\t" + detail
		}
		_, _ = fmt.Fprintln(w, line)
	}
	return w.Flush()
}

// printQueryRows prints the rows of all devices as one table, with the columns in the
// order of the controller. In a mixed answer each row also has the source of its device.
func printQueryRows(out io.Writer, a *FleetAnswer) error {
	mixed := a.Source == sourceMixed
	var rows [][]string
	for _, d := range a.Devices {
		for _, row := range d.Rows {
			cells := []string{cellText(d.Hostname, "-"), cellText(d.DeviceID, "-"), factAge(d.ObservedAt, a.AskedAt)}
			if mixed {
				cells = append(cells, cellText(d.Source, "-"))
			}
			for _, column := range a.Columns {
				cells = append(cells, escapeControl(row[column]))
			}
			rows = append(rows, cells)
		}
	}
	if len(rows) == 0 {
		return nil
	}
	_, _ = fmt.Fprintln(out)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	header := []string{"DEVICE", "ID", "AGE"}
	if mixed {
		header = append(header, "SOURCE")
	}
	for _, column := range a.Columns {
		header = append(header, escapeControl(column))
	}
	_, _ = fmt.Fprintln(w, strings.Join(header, "\t"))
	for _, cells := range rows {
		_, _ = fmt.Fprintln(w, strings.Join(cells, "\t"))
	}
	return w.Flush()
}
