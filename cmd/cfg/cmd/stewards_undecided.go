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
	// stewards a fleet selection left out because it could not decide them without their
	// stored DNA, and stewardsUndecidedByTagsHeader the one for those it could not decide
	// without their tags.
	stewardsUndecidedHeader       = "X-Stewards-Undecided"
	stewardsUndecidedByTagsHeader = "X-Stewards-Undecided-Tags"
	// maxWarnedUndecidedIDs is the most steward IDs the warning prints.
	maxWarnedUndecidedIDs = 50
)

// Overridable in tests; defaults to stderr.
var undecidedWarningWriter io.Writer = os.Stderr

// undecidedReasons says for each reason of a report what cannot be read.
var undecidedReasons = map[string]string{"dna_unreadable": "stored DNA", "tags_unreadable": "tags"}

// undecidedWarning returns the warning line for a value of the two headers, and ""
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
	unread, known := undecidedReasons[report.Reason]
	if !known || report.Count < 1 || report.Count < len(report.StewardIDs) {
		return ""
	}
	shown := report.StewardIDs[:min(len(report.StewardIDs), maxWarnedUndecidedIDs)]
	ids := make([]string, len(shown))
	for i, id := range shown {
		ids[i] = escapeControl(id)
	}
	line := fmt.Sprintf("Warning: %s left out because %s %s cannot be read",
		countOf(report.Count, "steward was", "stewards were"), map[bool]string{true: "its", false: "their"}[report.Count == 1], unread)
	if len(ids) == 0 {
		return line
	}
	line += ": " + strings.Join(ids, ", ")
	if more := report.Count - len(ids); more > 0 {
		line += fmt.Sprintf(" and %d more", more)
	}
	return line
}

// warnUndecidedStewards prints the warnings of resp to stderr, one for each header. One client
// prints each warning once, so a request that is sent again does not repeat it.
func (c *APIClient) warnUndecidedStewards(resp *http.Response) {
	for _, header := range []string{stewardsUndecidedHeader, stewardsUndecidedByTagsHeader} {
		line := undecidedWarning(resp.Header.Get(header))
		if line == "" {
			continue
		}
		if _, printed := c.undecidedWarned.LoadOrStore(line, struct{}{}); printed {
			continue
		}
		_, _ = fmt.Fprintln(undecidedWarningWriter, line)
	}
}
