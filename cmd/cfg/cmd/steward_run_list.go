// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

// runListMaxLimit is the longest page the controller returns.
const runListMaxLimit = 500

var (
	stewardRunListTenant string
	stewardRunListLimit  int
	stewardRunListOffset int
)

var stewardRunListCmd = &cobra.Command{
	Use:   "run-list",
	Short: "List runs, newest first",
	Long: `List the runs of a tenant, newest first: the run ID for run-status, run-result and
run-cancel, with the state, the job counts and the script of each run.

Without --tenant the list holds the runs of your own tenant; a root-scoped caller sees
every run it may read. A run that 'cfg steward run-script --tenant <tenant>' started
belongs to that tenant: list it with the same --tenant.

A page holds --limit runs. When it is full, a line on stderr names the --offset of the
next one; a run started in between moves the others on, so the next page can repeat a
run. -o json prints the runs of the page as the controller returned them.

Examples:
  cfg steward run-list
  cfg steward run-list --tenant client-1
  cfg steward run-list --limit 100 --offset 100
  cfg steward run-list -o json`,
	Args: cobra.NoArgs,
	RunE: runRunList,
}

func init() {
	addStewardConnFlags(stewardTLSInsecureUsage, stewardRunListCmd)
	stewardRunListCmd.Flags().StringVar(&stewardRunListTenant, "tenant", "", "List the runs of this tenant below yours (a client tenant)")
	stewardRunListCmd.Flags().IntVar(&stewardRunListLimit, "limit", 50, "Maximum number of runs to list (1-500)")
	stewardRunListCmd.Flags().IntVar(&stewardRunListOffset, "offset", 0, "Number of runs to skip, for the next page")
	stewardCmd.AddCommand(stewardRunListCmd)
}

// runListEntry is one run of GET /api/v1/runs, as far as the table shows it.
type runListEntry struct {
	runRecord
	ScriptRef string    `json:"script_ref"`
	CreatedAt time.Time `json:"created_at"`
}

// checkRunListFlags refuses flag values the controller would clamp or ignore, and an
// empty --tenant, which would list the caller's own tenant instead of the one meant.
func checkRunListFlags(tenantGiven bool) error {
	switch {
	case stewardRunListLimit < 1 || stewardRunListLimit > runListMaxLimit:
		return fmt.Errorf("--limit must be between 1 and %d", runListMaxLimit)
	case stewardRunListOffset < 0:
		return fmt.Errorf("--offset must not be negative")
	case tenantGiven && stewardRunListTenant == "":
		return fmt.Errorf("--tenant must not be empty")
	}
	return nil
}

func runRunList(cmd *cobra.Command, _ []string) error {
	if err := checkRunListFlags(cmd.Flags().Changed("tenant")); err != nil {
		return err
	}
	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}
	data, err := fetchRunList(context.Background(), client, stewardRunListTenant, stewardRunListLimit, stewardRunListOffset)
	if err != nil {
		return err
	}
	var runs []runListEntry
	if err := json.Unmarshal(data, &runs); err != nil {
		return fmt.Errorf("failed to parse run list: %w", err)
	}
	if reportJSONOutput() {
		err = printRunListJSON(os.Stdout, data)
	} else {
		err = printRunList(os.Stdout, runs)
	}
	if err == nil && len(runs) == stewardRunListLimit {
		_, err = fmt.Fprintf(os.Stderr, "This page is full; list the next runs with --offset %d\n", stewardRunListOffset+stewardRunListLimit)
	}
	return err
}

// fetchRunList returns the runs of one page of GET /api/v1/runs as the controller sent them.
func fetchRunList(ctx context.Context, client *APIClient, tenant string, limit, offset int) (json.RawMessage, error) {
	query := url.Values{"limit": {strconv.Itoa(limit)}, "offset": {strconv.Itoa(offset)}}
	if tenant != "" {
		query.Set("tenant", tenant)
	}
	resp, err := client.Get(ctx, "/api/v1/runs?"+query.Encode())
	if err != nil {
		return nil, fmt.Errorf("failed to list runs: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound && tenant != "" {
		return nil, fmt.Errorf("tenant %q not found: name your own tenant or one below it", tenant)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, apiErrorText(resp, body)
	}
	var apiResp struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		return nil, fmt.Errorf("failed to parse run list: %w", err)
	}
	return apiResp.Data, nil
}

// printRunListJSON writes the runs with every field the controller sent.
func printRunListJSON(out io.Writer, data json.RawMessage) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var runs []map[string]any
	if err := decoder.Decode(&runs); err != nil {
		return fmt.Errorf("failed to parse run list: %w", err)
	}
	return writeTerminalSafeJSON(out, runs)
}

func printRunList(out io.Writer, runs []runListEntry) error {
	if len(runs) == 0 {
		_, err := fmt.Fprintln(out, "No runs found.")
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "RUN ID\tSTATUS\tJOBS\tFAILED\tSCRIPT\tVERSION\tCREATED"); err != nil {
		return err
	}
	for _, run := range runs {
		if _, err := fmt.Fprintf(w, "%s\t%s\t%d/%d\t%d\t%s\t%s\t%s\n",
			sanitizeTerminal(run.RunID), sanitizeTerminal(run.Status), run.CompletedJobs, run.JobCount, run.FailedJobs,
			sanitizeTerminal(dashIfEmpty(run.ScriptRef)), sanitizeTerminal(dashIfEmpty(run.ScriptVersion)), run.CreatedAt.UTC().Format(time.RFC3339)); err != nil {
			return err
		}
	}
	return w.Flush()
}
