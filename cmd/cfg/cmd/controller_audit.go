// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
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

// Flags for cfg controller audit list.
var (
	auditSince     string
	auditUntil     string
	auditLimit     int
	auditOffset    int
	auditSeverity  string
	auditAction    string
	auditEventType string
	auditUserID    string
	auditResult    string
	auditModule    string
)

// controllerAuditCmd groups audit-log subcommands under cfg controller audit.
var controllerAuditCmd = &cobra.Command{
	Use:   "audit",
	Short: "Audit log commands",
	Long:  `Read and query controller audit log entries for the current tenant.`,
}

// controllerAuditListCmd lists audit log entries from the controller.
var controllerAuditListCmd = &cobra.Command{
	Use:   "list",
	Short: "List audit log entries",
	Long: `List audit log entries for the authenticated tenant.

Entries are returned in descending timestamp order. Use --since and --until to
narrow the time range, and --module to filter by resource-type prefix (e.g.
--module=hyperv returns entries whose ResourceType starts with "hyperv/").

Output format defaults to tabular text with columns:
  TIMESTAMP  SEVERITY  ACTION  USER  RESULT

Use --format=json to receive the entries as a JSON array on stdout.

When the controller has more entries than one page holds, the command says so
after the table (text) or on stderr (json); use --offset and --limit to read the
next page. With --module the controller filters after paging, so a page can be
empty while more entries exist.`,
	RunE: runControllerAuditList,
}

func init() {
	controllerAuditListCmd.Flags().StringVar(&auditSince, "since", "", "Return entries at or after this time (RFC3339, e.g. 2026-01-01T00:00:00Z)")
	controllerAuditListCmd.Flags().StringVar(&auditUntil, "until", "", "Return entries at or before this time (RFC3339)")
	controllerAuditListCmd.Flags().IntVar(&auditLimit, "limit", 50, "Maximum number of entries to return (1-500)")
	controllerAuditListCmd.Flags().IntVar(&auditOffset, "offset", 0, "Number of entries to skip (pagination)")
	controllerAuditListCmd.Flags().StringVar(&auditSeverity, "severity", "", "Filter by severity (low, medium, high, critical)")
	controllerAuditListCmd.Flags().StringVar(&auditAction, "action", "", "Filter by action string")
	controllerAuditListCmd.Flags().StringVar(&auditEventType, "event-type", "", "Filter by event type")
	controllerAuditListCmd.Flags().StringVar(&auditUserID, "user-id", "", "Filter by user ID")
	controllerAuditListCmd.Flags().StringVar(&auditResult, "result", "", "Filter by result (success, failure, error, denied)")
	controllerAuditListCmd.Flags().StringVar(&auditModule, "module", "", "Filter by resource-type prefix (e.g. hyperv)")

	controllerAuditCmd.AddCommand(controllerAuditListCmd)
	controllerCmd.AddCommand(controllerAuditCmd)
}

// auditEntry mirrors the fields of business.AuditEntry used for display.
// Defined locally to avoid importing the business package from the CLI layer.
type auditEntry struct {
	ID           string    `json:"id"`
	TenantID     string    `json:"tenant_id"`
	Timestamp    time.Time `json:"timestamp"`
	EventType    string    `json:"event_type"`
	Action       string    `json:"action"`
	UserID       string    `json:"user_id"`
	ResourceType string    `json:"resource_type"`
	ResourceID   string    `json:"resource_id"`
	Result       string    `json:"result"`
	Severity     string    `json:"severity"`
	Source       string    `json:"source"`
}

func runControllerAuditList(_ *cobra.Command, _ []string) error {
	client, err := getControllerClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	params := url.Values{}
	if auditSince != "" {
		params.Set("since", auditSince)
	}
	if auditUntil != "" {
		params.Set("until", auditUntil)
	}
	params.Set("limit", strconv.Itoa(auditLimit))
	params.Set("offset", strconv.Itoa(auditOffset))
	if auditSeverity != "" {
		params.Set("severity", auditSeverity)
	}
	if auditAction != "" {
		params.Set("action", auditAction)
	}
	if auditEventType != "" {
		params.Set("event_type", auditEventType)
	}
	if auditUserID != "" {
		params.Set("user_id", auditUserID)
	}
	if auditResult != "" {
		params.Set("result", auditResult)
	}
	if auditModule != "" {
		params.Set("module", auditModule)
	}

	path := "/api/v1/audit/entries?" + params.Encode()
	resp, err := client.Get(context.Background(), path)
	if err != nil {
		return fmt.Errorf("failed to fetch audit entries: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			fmt.Fprintf(os.Stderr, "Failed to close response body: %v\n", closeErr)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("API request failed: %s - %s", resp.Status, string(body))
	}

	data, err := decodeAuditList(resp.Body)
	if err != nil {
		return err
	}
	return printAuditEntries(os.Stdout, os.Stderr, data, healthFormat == "json")
}

// decodeAuditList reads the {"data": {"entries": [...], "has_more": bool}} answer. The
// controller always sends an entries array, so an answer without one is an error and
// never reads as an empty audit log.
func decodeAuditList(body io.Reader) (auditListData, error) {
	var apiResp struct {
		Data struct {
			Entries *[]auditEntry `json:"entries"`
			HasMore bool          `json:"has_more"`
		} `json:"data"`
	}
	if err := json.NewDecoder(body).Decode(&apiResp); err != nil {
		return auditListData{}, fmt.Errorf("failed to parse response: %w", err)
	}
	if apiResp.Data.Entries == nil {
		return auditListData{}, fmt.Errorf("failed to parse response: no data.entries array in the controller's answer")
	}
	return auditListData{Entries: *apiResp.Data.Entries, HasMore: apiResp.Data.HasMore}, nil
}

// auditListData is the data payload of GET /api/v1/audit/entries
// (auditListResponse in features/controller/api/handlers_audit.go).
type auditListData struct {
	Entries []auditEntry `json:"entries"`
	HasMore bool         `json:"has_more"`
}

// auditMoreNotice tells the operator that the controller holds more entries than this
// page shows and how to read the next one.
// The controller reads a negative offset as 0 and clamps the page size to 1-500, so the
// next offset uses the same rules.
func auditMoreNotice(offset, limit int) string {
	offset = max(0, offset)
	limit = max(1, min(limit, 500))
	return fmt.Sprintf("More audit entries exist: use --offset %d (and --limit) to read the next page.", offset+limit)
}

// printAuditEntries writes one page of audit entries. JSON output keeps stdout a JSON
// array of entries and writes the more-entries notice to errOut; text output prints a
// table, or "No audit entries found", followed by the notice.
func printAuditEntries(out, errOut io.Writer, data auditListData, asJSON bool) error {
	entries := data.Entries
	if entries == nil {
		entries = []auditEntry{}
	}
	if asJSON {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(entries); err != nil {
			return err
		}
		if data.HasMore {
			_, err := fmt.Fprintln(errOut, auditMoreNotice(auditOffset, auditLimit))
			return err
		}
		return nil
	}

	if len(entries) == 0 {
		if _, err := fmt.Fprintln(out, "No audit entries found"); err != nil {
			return err
		}
	} else if err := writeAuditTable(out, entries); err != nil {
		return err
	}
	if data.HasMore {
		_, err := fmt.Fprintln(out, auditMoreNotice(auditOffset, auditLimit))
		return err
	}
	return nil
}

// writeAuditTable prints entries as the TIMESTAMP SEVERITY ACTION USER RESULT table.
func writeAuditTable(out io.Writer, entries []auditEntry) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "TIMESTAMP\tSEVERITY\tACTION\tUSER\tRESULT"); err != nil {
		return err
	}
	for _, e := range entries {
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			e.Timestamp.Format(time.RFC3339),
			e.Severity,
			e.Action,
			e.UserID,
			e.Result,
		); err != nil {
			return err
		}
	}
	return w.Flush()
}
