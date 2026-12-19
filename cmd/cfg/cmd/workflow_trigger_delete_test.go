// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noContentServer answers every request 204 with no body, as the delete route does.
func noContentServer(t *testing.T) *triggerServer {
	return newTriggerServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
}

func TestWorkflowTriggerDelete_SendsDeleteAndPrintsID(t *testing.T) {
	ciReportOnFailure(t)
	ts := noContentServer(t)
	out, err := runTriggerCmd(t, "workflow", "trigger", "delete", "trg-1", "--force", "--url", ts.URL)
	require.NoError(t, err)
	assert.Equal(t, []triggerRequest{{http.MethodDelete, "/api/v1/triggers/trg-1", ""}}, ts.requests())
	assert.Equal(t, "Trigger trg-1 deleted\n", out)
}

func TestWorkflowTriggerDelete_TenantQuery(t *testing.T) {
	ciReportOnFailure(t)
	ts := noContentServer(t)
	_, err := runTriggerCmd(t, "workflow", "trigger", "delete", "trg-1", "--force", "--tenant", "client-1/x", "--url", ts.URL)
	require.NoError(t, err)
	assert.Equal(t, []triggerRequest{{http.MethodDelete, "/api/v1/triggers/trg-1", "tenant=client-1%2Fx"}}, ts.requests())

	for _, bad := range []string{"", "client 1", "c\x1b"} {
		ts := noContentServer(t)
		_, err := runTriggerCmd(t, "workflow", "trigger", "delete", "trg-1", "--force", "--tenant", bad, "--url", ts.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--tenant")
		assert.Empty(t, ts.requests())
	}
}

func TestWorkflowTriggerDelete_MalformedIDRefusedLocally(t *testing.T) {
	ciReportOnFailure(t)
	for _, id := range []string{".", "a/b", "a\\b", "x..y", "bad\x1bid", "bad\u202eid"} {
		ts := noContentServer(t)
		_, err := runTriggerCmd(t, "workflow", "trigger", "delete", id, "--force", "--url", ts.URL)
		require.Error(t, err, "id %q", id)
		assert.Empty(t, ts.requests(), "id %q", id)
	}
}

func TestWorkflowTriggerDelete_NotFoundSameForUnknownAndOtherTenant(t *testing.T) {
	ciReportOnFailure(t)
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusNotFound, triggerNotFoundBody()))
	_, err := runTriggerCmd(t, "workflow", "trigger", "delete", "trg-1", "--force", "--url", ts.URL)
	require.Error(t, err)
	assert.Equal(t, `trigger "trg-1" not found`, err.Error())
}

func TestWorkflowTriggerDelete_ForbiddenPrintsSentence(t *testing.T) {
	ciReportOnFailure(t)
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusForbidden, map[string]any{"error": "x", "code": "permission_missing"}))
	_, err := runTriggerCmd(t, "workflow", "trigger", "delete", "trg-1", "--force", "--url", ts.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "delete trigger")
	assert.Contains(t, err.Error(), triggerCodeSentences["permission_missing"])

	plain := newTriggerServer(t, respondTriggerJSON(t, http.StatusForbidden, map[string]any{"error": "forbidden"}))
	_, err = runTriggerCmd(t, "workflow", "trigger", "delete", "trg-1", "--force", "--url", plain.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "403")
}

func TestWorkflowTriggerDelete_ConfirmationPrompt(t *testing.T) {
	ciReportOnFailure(t)
	t.Cleanup(func() { rootCmd.SetIn(nil) })

	t.Run("no answer aborts and sends nothing", func(t *testing.T) {
		ts := noContentServer(t)
		rootCmd.SetIn(strings.NewReader("n\n"))
		out, err := runTriggerCmd(t, "workflow", "trigger", "delete", "trg-1", "--url", ts.URL)
		require.Error(t, err)
		assert.Contains(t, out, "Delete trigger")
		assert.Empty(t, ts.requests())
	})
	t.Run("yes deletes", func(t *testing.T) {
		ts := noContentServer(t)
		rootCmd.SetIn(strings.NewReader("y\n"))
		out, err := runTriggerCmd(t, "workflow", "trigger", "delete", "trg-1", "--url", ts.URL)
		require.NoError(t, err)
		assert.Contains(t, out, "Trigger trg-1 deleted")
		assert.Len(t, ts.requests(), 1)
	})
}
