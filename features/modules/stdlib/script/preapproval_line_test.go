// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPreapprovalHeaderLine(t *testing.T) {
	cases := map[ShellType]string{
		ShellBash:       "# cfgms-preapproved: automation",
		ShellPowerShell: "# cfgms-preapproved: automation",
		ShellPwsh:       "# cfgms-preapproved: automation",
		ShellPython3:    "# cfgms-preapproved: automation",
		ShellCmd:        "REM cfgms-preapproved: automation",
	}
	for shell, want := range cases {
		line := PreapprovalHeaderLine(shell)
		assert.Equal(t, want, line, string(shell))
		// The line it names is exactly what the parser accepts.
		requested, err := ParsePreapprovalRequest(line+"\necho hi\n", shell)
		require.NoError(t, err)
		assert.True(t, requested, string(shell))
	}
	assert.Equal(t, "", PreapprovalHeaderLine(ShellType("nope")))
}

func TestPreapprovalMissingReason(t *testing.T) {
	for _, shell := range []ShellType{ShellBash, ShellPowerShell, ShellCmd} {
		reason := PreapprovalMissingReason(shell)
		assert.Contains(t, reason, "`"+PreapprovalHeaderLine(shell)+"`", string(shell))
		assert.True(t, IsPreapprovalMissingReason(reason), string(shell))
	}
	assert.False(t, IsPreapprovalMissingReason("script header is not valid: unknown script header directive"))
	assert.False(t, IsPreapprovalMissingReason(PreapprovalMissingReason(ShellBash)+" extra"))
	assert.False(t, IsPreapprovalMissingReason(""))
}
