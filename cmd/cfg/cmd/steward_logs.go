// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/spf13/cobra"
)

var (
	stewardLogsTail   int
	stewardLogsSince  string
	stewardLogsUntil  string
	stewardLogsLevel  string
	stewardLogsSource string
	stewardLogsModule string
	stewardLogsJSON   bool
)

var (
	stewardLogsLevels  = []string{"DEBUG", "INFO", "WARN", "ERROR", "FATAL"}
	stewardLogsSources = []string{"steward", "launcher", "events", "all"}
)

// stewardLogsCmd reads the logs the controller holds for one or more stewards.
var stewardLogsCmd = &cobra.Command{
	Use:   "logs <selector>",
	Short: "Read what the controller holds of the logs of the stewards matching a selector",
	Long: `Read what the controller holds of the log of every steward the selector matches:
the events the steward reports and, from a steward that sends them, its own log
and the log of its launcher.

Sources (--source): steward, launcher, events, or all of them (the default).

Each entry is one line: time, level, source, component, message and then the
other fields as key=value. The entries go to stdout. How complete the answer is
goes to stderr: up to what time the controller has each log, each gap, when the
steward was last seen and whether --tail cut older entries.

A steward that never registered, or cannot connect, has no log at the controller.
A steward that does not send its log has only events there. The answer says for
each log when the controller has not received it.

Examples:
  # Exact hostname (bare token, no quotes needed)
  cfg steward logs web-01

  # Exact hostname in a child tenant
  cfg steward logs acme-corp/web-01

  # Hostname glob — all hosts starting with 'web-' (must quote)
  cfg steward logs 'web-*' --tail 20

  # Warnings and errors of Linux hosts
  cfg steward logs os:linux --level WARN,ERROR,FATAL

  # The log text (not the events) of one component over the last hour
  cfg steward logs web-01 --since 1h --module execution

  # The launcher log in a time range
  cfg steward logs web-01 --source launcher --since 2026-01-05T08:00:00Z --until 2026-01-05T12:00:00Z`,
	Args: cobra.ExactArgs(1),
	RunE: runStewardLogs,
}

func init() {
	f := stewardLogsCmd.Flags()
	f.IntVar(&stewardLogsTail, "tail", 100, "Number of newest entries to return (1-1000)")
	f.StringVar(&stewardLogsSince, "since", "", "Oldest time: a duration ago (e.g. 1h) or an RFC 3339 time")
	f.StringVar(&stewardLogsUntil, "until", "", "Newest time: a duration ago (e.g. 30m) or an RFC 3339 time")
	f.StringVar(&stewardLogsLevel, "level", "", "Log levels, comma separated (DEBUG, INFO, WARN, ERROR, FATAL)")
	f.StringVar(&stewardLogsSource, "source", "all", "Sources, comma separated (steward, launcher, events, all)")
	f.StringVar(&stewardLogsModule, "module", "", "Component of a log entry; events have none and are left out")
	f.BoolVar(&stewardLogsJSON, "json", false, "Emit raw JSON output instead of human-readable text")
}

// stewardLogEntry is one log line or event of the logs answer.
type stewardLogEntry struct {
	Timestamp string                 `json:"timestamp"`
	Level     string                 `json:"level"`
	Message   string                 `json:"message"`
	Component string                 `json:"component"`
	Source    string                 `json:"source"`
	Fields    map[string]interface{} `json:"fields"`
}

type stewardLogItem struct {
	Detection      *stewardLogEntry `json:"detection"`
	Outcome        *stewardLogEntry `json:"outcome"`
	PendingOutcome bool             `json:"pending_outcome"`
}

type stewardLogGap struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Count int64  `json:"count"`
}

type stewardLogSource struct {
	Through string          `json:"through"`
	Gaps    []stewardLogGap `json:"gaps"`
}

type stewardLogCompleteness struct {
	LastSeen    string                      `json:"last_seen"`
	WindowStart string                      `json:"window_start"`
	Removed     string                      `json:"removed_through"`
	Withheld    string                      `json:"withheld_before"`
	Truncated   bool                        `json:"truncated"`
	Sources     map[string]stewardLogSource `json:"sources"`
}

type stewardLogAnswer struct {
	Events       []stewardLogItem        `json:"events"`
	Completeness *stewardLogCompleteness `json:"completeness"`
}

// decodeStewardLogs decodes the logs answer. An answer without an events list
// is an error, so that it is never shown as "no entries".
func decodeStewardLogs(body []byte) (stewardLogAnswer, error) {
	var envelope struct {
		Data *stewardLogAnswer `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return stewardLogAnswer{}, fmt.Errorf("cannot read the logs answer: %w", err)
	}
	if envelope.Data == nil || envelope.Data.Events == nil {
		return stewardLogAnswer{}, errors.New("cannot read the logs answer: it has no list of events")
	}
	return *envelope.Data, nil
}

// splitList splits a comma separated flag value and trims each item.
func splitList(value string) []string {
	items := strings.Split(value, ",")
	for i := range items {
		items[i] = strings.TrimSpace(items[i])
	}
	return items
}

// parseLogsList normalizes a comma list and refuses an item that is not allowed.
func parseLogsList(flag, value string, normalize func(string) string, allowed []string) ([]string, error) {
	items := splitList(value)
	for i, item := range items {
		items[i] = normalize(item)
		if !slices.Contains(allowed, items[i]) {
			return nil, fmt.Errorf("invalid --%s %q: use %s", flag, item, strings.Join(allowed, ", "))
		}
	}
	return items, nil
}

// parseLogsTime resolves a --since or --until value: a duration before now, or
// an RFC 3339 time.
func parseLogsTime(flag, value string, now time.Time) (time.Time, error) {
	if d, err := time.ParseDuration(value); err == nil && d >= 0 {
		return now.Add(-d), nil
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("invalid --%s %q: use a duration (e.g. 1h, 30m) or an RFC 3339 time", flag, value)
}

// addLogsTimeRange validates --since and --until and adds them to the query.
func addLogsTimeRange(v url.Values) error {
	now := time.Now()
	var since, until time.Time
	var err error
	if stewardLogsSince != "" {
		if since, err = parseLogsTime("since", stewardLogsSince, now); err != nil {
			return err
		}
		v.Set("since", stewardLogsSince)
	}
	if stewardLogsUntil != "" {
		if until, err = parseLogsTime("until", stewardLogsUntil, now); err != nil {
			return err
		}
		v.Set("until", stewardLogsUntil)
	}
	if !since.IsZero() && !until.IsZero() && since.After(until) {
		return errors.New("invalid time range: --since is later than --until")
	}
	return nil
}

// addLogsSelection validates --level and --source and adds them to the query.
func addLogsSelection(v url.Values) error {
	if stewardLogsLevel != "" {
		levels, err := parseLogsList("level", stewardLogsLevel, strings.ToUpper, stewardLogsLevels)
		if err != nil {
			return err
		}
		v.Set("level", strings.Join(levels, ","))
	}
	sources, err := parseLogsList("source", stewardLogsSource, strings.ToLower, stewardLogsSources)
	if err != nil {
		return err
	}
	// The API reads an absent source as every source.
	if !slices.Contains(sources, "all") {
		v.Set("source", strings.Join(sources, ","))
	}
	return nil
}

// stewardLogsQuery validates the flags and builds the query of the logs request.
func stewardLogsQuery() (url.Values, error) {
	if stewardLogsTail < 1 || stewardLogsTail > 1000 {
		return nil, fmt.Errorf("invalid --tail %d: use 1 to 1000", stewardLogsTail)
	}
	if len(stewardLogsModule) > 128 {
		return nil, errors.New("invalid --module: longer than 128 characters")
	}
	v := url.Values{}
	v.Set("tail", fmt.Sprintf("%d", stewardLogsTail))
	if stewardLogsModule != "" {
		v.Set("module", stewardLogsModule)
	}
	if err := addLogsTimeRange(v); err != nil {
		return nil, err
	}
	if err := addLogsSelection(v); err != nil {
		return nil, err
	}
	return v, nil
}

// fetchStewardLogs returns the body of one steward's logs answer, checked to be
// readable.
func fetchStewardLogs(ctx context.Context, client *APIClient, stewardID, query string) (json.RawMessage, error) {
	resp, err := client.Get(ctx, "/api/v1/stewards/"+url.PathEscape(stewardID)+"/logs?"+query)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch logs: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "failed to close response body: %v\n", err)
		}
	}()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("steward %s not found", stewardID)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API request failed: %s - %s", resp.Status, logging.SanitizeLogValue(string(body)))
	}
	if _, err := decodeStewardLogs(body); err != nil {
		return nil, err
	}
	return body, nil
}

func runStewardLogs(_ *cobra.Command, args []string) error {
	query, err := stewardLogsQuery()
	if err != nil {
		return err
	}
	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}
	matches, err := resolveOrFailFast(context.Background(), client, args[0])
	if err != nil {
		return err
	}

	queryStr := query.Encode()
	results, overallErr := fanOutConcurrent(context.Background(), matches,
		func(ctx context.Context, s StewardInfo) (json.RawMessage, error) {
			return fetchStewardLogs(ctx, client, s.ID, queryStr)
		})

	if stewardLogsJSON {
		encoded, err := json.MarshalIndent(keyedOutput(matches, results), "", "  ")
		if err != nil {
			return err
		}
		if _, err := fmt.Println(escapeInvisible(string(encoded))); err != nil {
			return err
		}
		return overallErr
	}
	if len(matches) == 1 && overallErr != nil {
		return results[stewardKey(matches[0])].Err
	}
	printStewardLogsResults(matches, results)
	return overallErr
}

// escapeInvisible writes the control and format characters of text as JSON
// escapes. The text is from an endpoint, and a terminal may obey them. In JSON
// they only stand in strings, so the value stays the same.
func escapeInvisible(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r == '\n' || !unicode.In(r, unicode.Cc, unicode.Cf) {
			b.WriteRune(r)
			continue
		}
		for _, unit := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, "\\u%04x", unit)
		}
	}
	return b.String()
}

// printStewardLogsResults prints each steward's entries to stdout, followed by
// the completeness of its answer on stderr.
func printStewardLogsResults(matches []StewardInfo, results map[string]fanOutResult) {
	for _, m := range matches {
		key := stewardKey(m)
		name := logging.SanitizeLogValue(key)
		r := results[key]
		answer, err := stewardLogAnswer{}, r.Err
		if err == nil {
			answer, err = decodeStewardLogs(r.Payload)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: %s\n", name, logging.SanitizeLogValue(err.Error()))
			continue
		}
		if len(matches) > 1 {
			fmt.Printf("=== %s ===\n", name)
		}
		printStewardLogEntries(os.Stdout, answer.Events)
		printStewardLogCompleteness(os.Stderr, name, answer)
	}
}

func printStewardLogEntries(w io.Writer, items []stewardLogItem) {
	for _, item := range items {
		if item.Detection == nil {
			continue
		}
		_, _ = fmt.Fprintln(w, formatStewardLogEntry(item.Detection))
		if item.Outcome != nil {
			_, _ = fmt.Fprintln(w, "  outcome: "+formatStewardLogEntry(item.Outcome))
		} else if item.PendingOutcome {
			_, _ = fmt.Fprintln(w, "  outcome: pending")
		}
	}
}

// stewardLogShownFields are fields whose value the entry already shows.
var stewardLogShownFields = []string{"steward_id", "service_name", "component"}

// formatStewardLogEntry renders one entry as one line. Every part is text from
// an endpoint, so control characters are removed before it reaches the terminal.
func formatStewardLogEntry(e *stewardLogEntry) string {
	parts := []string{e.Timestamp, e.Level, e.Source, dashIfEmpty(e.Component), e.Message}
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		if !strings.HasPrefix(k, "log_") && !slices.Contains(stewardLogShownFields, k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, k+"="+stewardLogFieldText(e.Fields[k]))
	}
	return escapeInvisible(oneLine(strings.Join(parts, " ")))
}

// oneLine replaces every control character and does not shorten s: the controller
// already bounds an entry, and what it holds is shown whole.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '_'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// stewardLogFieldText is a string field as it is and any other value as JSON.
func stewardLogFieldText(value interface{}) string {
	if s, ok := value.(string); ok {
		return s
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(encoded)
}

// printStewardLogCompleteness says in words how complete one answer is.
func printStewardLogCompleteness(w io.Writer, name string, answer stewardLogAnswer) {
	say := func(format string, args ...interface{}) {
		_, _ = fmt.Fprintf(w, "  "+format+"\n", args...)
	}
	_, _ = fmt.Fprintf(w, "Completeness of %s:\n", name)
	if len(answer.Events) == 0 {
		say("No entries match.")
	}
	c := answer.Completeness
	if c == nil {
		say("The controller did not say how complete this answer is.")
		return
	}
	if c.WindowStart != "" {
		say("Entries shown start no earlier than %s.", logging.SanitizeLogValue(c.WindowStart))
	}
	if removedInside(c.Removed, c.WindowStart) {
		say("Entries up to %s may be missing: the controller keeps a limited log of each steward and removed the oldest.",
			logging.SanitizeLogValue(c.Removed))
	}
	if c.Withheld != "" {
		say("Entries before %s may not be available to you.", logging.SanitizeLogValue(c.Withheld))
	}
	printStewardLogSources(say, c.Sources)
	if c.LastSeen != "" {
		say("Steward last seen %s.", logging.SanitizeLogValue(c.LastSeen))
	} else {
		say("The controller has no record of when this steward was last seen.")
	}
	if c.Truncated {
		say("The list is cut: older entries or gaps are left out. Raise --tail (now %d) or narrow the time range.", stewardLogsTail)
	}
}

// removedInside reports whether the controller removed entries that lie in the
// window.
func removedInside(removedThrough, windowStart string) bool {
	removed, removedErr := time.Parse(time.RFC3339, removedThrough)
	start, startErr := time.Parse(time.RFC3339, windowStart)
	return removedErr == nil && startErr == nil && !removed.Before(start)
}

// gapSize names the number of entries in a gap; the controller may not know it.
func gapSize(count int64) string {
	if count == 0 {
		return "an unknown number of entries"
	}
	return fmt.Sprintf("%d entries", count)
}

// requestedLogSources are the log sources the controller reports completeness for.
func requestedLogSources() []string {
	requested := splitList(strings.ToLower(stewardLogsSource))
	all := slices.Contains(requested, "all")
	return slices.DeleteFunc([]string{"steward", "launcher"}, func(name string) bool {
		return !all && !slices.Contains(requested, name)
	})
}

func printStewardLogSources(say func(string, ...interface{}), sources map[string]stewardLogSource) {
	requested := requestedLogSources()
	if len(requested) == 0 {
		say("Stored events carry no completeness information.")
	}
	for _, name := range requested {
		source, ok := sources[name]
		if !ok {
			say("%s log: the controller did not say how complete it is.", name)
			continue
		}
		printStewardLogSource(say, name, source)
	}
}

func printStewardLogSource(say func(string, ...interface{}), name string, source stewardLogSource) {
	through := logging.SanitizeLogValue(source.Through)
	switch {
	case through == "":
		say("%s log: the controller has not received this log, or only a part of it.", name)
	case len(source.Gaps) == 0:
		say("%s log: complete up to %s.", name, through)
	default:
		say("%s log: complete up to %s, except the gaps below.", name, through)
	}
	for _, gap := range source.Gaps {
		say("  gap: %s missing between %s and %s.", gapSize(gap.Count),
			logging.SanitizeLogValue(gap.From), logging.SanitizeLogValue(gap.To))
	}
}
