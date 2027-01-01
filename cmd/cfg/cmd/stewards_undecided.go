// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

const (
	// stewardsUndecidedHeader is the response header in which the controller names the
	// stewards a fleet selection left out because it could not decide them.
	stewardsUndecidedHeader = "X-Stewards-Undecided"
	// maxWarnedUndecidedIDs is the most steward IDs the warning prints.
	maxWarnedUndecidedIDs = 50
)

// Overridable in tests; defaults to stderr.
var undecidedWarningWriter io.Writer = os.Stderr

// undecidedWarning returns the warning line for a value of stewardsUndecidedHeader, and ""
// for an absent or malformed value or a reason this client does not know.
func undecidedWarning(value string) string {
	var report struct {
		Count      int      `json:"count"`
		Reason     string   `json:"reason"`
		StewardIDs []string `json:"steward_ids"`
	}
	if value == "" || json.Unmarshal([]byte(value), &report) != nil {
		return ""
	}
	if report.Reason != "dna_unreadable" || report.Count < 1 || report.Count < len(report.StewardIDs) {
		return ""
	}
	shown := report.StewardIDs[:min(len(report.StewardIDs), maxWarnedUndecidedIDs)]
	ids := make([]string, len(shown))
	for i, id := range shown {
		ids[i] = escapeControl(id)
	}
	line := fmt.Sprintf("Warning: %s left out because %s stored DNA cannot be read",
		countOf(report.Count, "steward was", "stewards were"), map[bool]string{true: "its", false: "their"}[report.Count == 1])
	if len(ids) == 0 {
		return line
	}
	line += ": " + strings.Join(ids, ", ")
	if more := report.Count - len(ids); more > 0 {
		line += fmt.Sprintf(" and %d more", more)
	}
	return line
}

// warnUndecidedStewards prints the warning of resp to stderr. One client prints each
// warning once, so a request that is sent again does not repeat it.
func (c *APIClient) warnUndecidedStewards(resp *http.Response) {
	line := undecidedWarning(resp.Header.Get(stewardsUndecidedHeader))
	if line == "" {
		return
	}
	if _, printed := c.undecidedWarned.LoadOrStore(line, struct{}{}); printed {
		return
	}
	_, _ = fmt.Fprintln(undecidedWarningWriter, line)
}
