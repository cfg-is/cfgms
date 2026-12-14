// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package scriptrelay

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// TestRelayPipeSDDL proves the relay pipe is owner-only for a system-context
// script, and for a logged_in_user script adds exactly one ACE for the session
// user's SID that grants read and write but not FILE_CREATE_PIPE_INSTANCE. A SID
// that is not in S-1-... form never reaches the descriptor.
func TestRelayPipeSDDL(t *testing.T) {
	sddl, err := relayPipeSDDL(nil)
	require.NoError(t, err)
	assert.Equal(t, "D:P(A;;GA;;;OW)", sddl)

	const sid = "S-1-5-21-1004336348-1177238915-682003330-1001"
	sddl, err = relayPipeSDDL(&script.ExecutionUser{Name: "alice", UID: -1, GID: -1, SID: sid})
	require.NoError(t, err)
	assert.Equal(t, "D:P(A;;GA;;;OW)(A;;0x12019b;;;"+sid+")", sddl)
	assert.Equal(t, 2, strings.Count(sddl, "(A;"), "owner ACE plus one user ACE")

	assert.Zero(t, pipeUserAccessMask&fileCreatePipeInstance, "the user ACE must not grant FILE_CREATE_PIPE_INSTANCE")
	const fileGenericRead, fileGenericWrite = 0x120089, 0x120116
	assert.Equal(t, fileGenericRead, pipeUserAccessMask&fileGenericRead, "the user ACE grants FILE_GENERIC_READ")
	assert.Equal(t, fileGenericWrite&^fileCreatePipeInstance, pipeUserAccessMask&fileGenericWrite, "the user ACE grants FILE_GENERIC_WRITE less create-instance")

	for _, bad := range []string{"", "alice", "S-1-5-21-1)(A;;GA;;;WD", "S-1-5-21-1\r\n", "s-1-5-18", "S-1-"} {
		_, err := relayPipeSDDL(&script.ExecutionUser{Name: "x", SID: bad})
		assert.Error(t, err, "SID %q must be refused", bad)
	}
}
