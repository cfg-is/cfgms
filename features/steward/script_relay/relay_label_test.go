// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package scriptrelay

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestExecIDLabel verifies the execution-ID label embedded in the socket
// directory or pipe name keeps only [A-Za-z0-9_-], so it cannot introduce path
// separators, traversal elements or pipe-name syntax, and is bounded in length.
func TestExecIDLabel(t *testing.T) {
	assert.Equal(t, "exec-1_a_b", execIDLabel("exec-1_a.b"))
	assert.Equal(t, "______etc", execIDLabel("../../etc"))
	assert.Equal(t, "exec-relay-lib", execIDLabel("exec-relay-lib"))
	assert.Equal(t, "a_b_c_d_e", execIDLabel("a/b\\c\x00d e"))
	assert.Equal(t, "_", execIDLabel("é"))
	assert.Len(t, execIDLabel(strings.Repeat("x", 200)), maxExecIDLabelLen)
}
