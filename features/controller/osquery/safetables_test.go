// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A person who builds a set with raw queries sees which tables open command lines.
func TestSafeTables_MarkCommandLines(t *testing.T) {
	marked := map[string]bool{}
	for _, table := range SafeTables() {
		marked[table.Name] = table.CommandLines
		if table.CommandLines {
			assert.False(t, table.Private, "%s: private says it already", table.Name)
		}
	}
	for _, name := range []string{"processes", "launchd", "services"} {
		assert.True(t, marked[name], name)
	}
	assert.False(t, marked["uptime"])
}
