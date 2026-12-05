// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Issue #6602: the presence-gated table of the security architecture document is
// kept by hand and had drifted from permissionAssurance. These tests fail when a
// permission gains or loses RequireUserPresence, or a presence exemption is added,
// without the table changing with it.

const (
	securityArchitectureDoc = "../../../docs/security/architecture.md"
	presenceTableMarker     = "<!-- presence-gated-permissions-table -->"
)

var presenceTablePermissionCell = regexp.MustCompile("^`([a-z0-9:-]+)`$")

// presenceTableRows returns the rows of the table that follows presenceTableMarker,
// keyed by the permission ID in the first column.
func presenceTableRows(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile(securityArchitectureDoc)
	require.NoError(t, err, "%s must exist", securityArchitectureDoc)

	_, afterMarker, found := strings.Cut(string(data), presenceTableMarker)
	require.True(t, found, "%s must contain the marker %s directly above the presence-gated table",
		securityArchitectureDoc, presenceTableMarker)

	rows := map[string]string{}
	for _, line := range presenceTableBody(afterMarker) {
		cell := strings.TrimSpace(strings.SplitN(line, "|", 3)[1])
		m := presenceTablePermissionCell.FindStringSubmatch(cell)
		require.NotNil(t, m, "%s: the first column of a presence-gated table row must be one permission ID in backticks, got %q",
			securityArchitectureDoc, cell)
		_, duplicate := rows[m[1]]
		require.False(t, duplicate, "%s: the presence-gated table lists %s twice", securityArchitectureDoc, m[1])
		rows[m[1]] = line
	}
	require.NotEmpty(t, rows, "%s: no table rows follow the marker %s", securityArchitectureDoc, presenceTableMarker)
	return rows
}

// presenceTableBody returns the data rows of the first Markdown table in text: the
// lines after the header and separator rows, up to the first line that is not a row.
func presenceTableBody(text string) []string {
	var table []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "|") {
			table = append(table, line)
			continue
		}
		if len(table) > 0 {
			break
		}
	}
	if len(table) < 2 {
		return nil
	}
	return table[2:]
}

func TestSecurityArchitectureDoc_PresenceTableMatchesRegistry(t *testing.T) {
	rows := presenceTableRows(t)

	var missing, extra []string
	for perm, req := range permissionAssurance {
		if _, listed := rows[perm]; req.RequireUserPresence && !listed {
			missing = append(missing, perm)
		}
	}
	for perm := range rows {
		if !permissionAssurance[perm].RequireUserPresence {
			extra = append(extra, perm)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)

	assert.Empty(t, missing,
		"%s: RequireUserPresence permissions in permissionAssurance with no row in the presence-gated table", securityArchitectureDoc)
	assert.Empty(t, extra,
		"%s: presence-gated table rows for permissions that are not RequireUserPresence in permissionAssurance", securityArchitectureDoc)
}

func TestSecurityArchitectureDoc_PresenceTableNamesExemptRoutes(t *testing.T) {
	rows := presenceTableRows(t)

	var unnamed []string
	for perm, req := range permissionAssurance {
		row, listed := rows[perm]
		if !listed {
			continue
		}
		for _, route := range req.PresenceExemptRoutes {
			if !strings.Contains(row, "`"+route+"`") {
				unnamed = append(unnamed, perm+": "+route)
			}
		}
	}
	sort.Strings(unnamed)

	assert.Empty(t, unnamed,
		"%s: PresenceExemptRoutes entries not named, as `METHOD path`, in their permission's row of the presence-gated table", securityArchitectureDoc)
}
