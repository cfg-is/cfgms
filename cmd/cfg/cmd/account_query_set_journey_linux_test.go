// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// TestAccountQuerySetJourney drives cfg account set-query-set and show-query-set against a
// real running controller, as the role journey does (role_subject_journey_linux_test.go).
//
// Linux only (file suffix), for the reason the approved-key journey gives.

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func TestAccountQuerySetJourney(t *testing.T) {
	c := startRoleJourney(t)
	t.Cleanup(resetAccountQuerySetFlags)
	run := func(args ...string) (string, error) {
		t.Helper()
		resetAccountQuerySetFlags()
		stdout, _, err := c.runAdmin(t, append([]string{"account"}, args...)...)
		return stdout, err
	}
	mustRun := func(args ...string) string {
		t.Helper()
		stdout, err := run(args...)
		require.NoError(t, err, "cfg account %v", args)
		return stdout
	}
	c.assign(t)

	assert.Equal(t, "Account "+roleJourneyPerson+" has no own query set: the sets of its roles count.\n",
		mustRun("show-query-set", roleJourneyPerson))

	tapsBefore := len(c.tapped())
	assert.Equal(t, "Account "+roleJourneyPerson+" now has the own query set agent-default. "+ownQuerySetRule+"\n",
		mustRun("set-query-set", roleJourneyPerson, "--query-set", "agent-default", "--justification", roleJourneyJustification))
	taps := c.tapped()
	require.Len(t, taps, tapsBefore+1, "the change took one presence tap")
	assert.Equal(t, journeyTap{Permission: "rbac:update-role", Method: http.MethodPut,
		Path: "/api/v1/rbac/subjects/" + c.subjectID + "/query-set"}, taps[len(taps)-1])

	assert.Equal(t, "Own query set of account "+roleJourneyPerson+": agent-default. "+ownQuerySetRule+"\n",
		mustRun("show-query-set", roleJourneyPerson))
	assert.Contains(t, mustRun("show-query-set", roleJourneyPerson, "--output", "json"), `"query_set_id": "agent-default"`)

	stdout, stderr, err := c.runRole(t, "assigned", "--account", roleJourneyPerson)
	require.NoError(t, err, stderr)
	assert.Contains(t, stdout, roleJourneyRole)
	assert.Contains(t, stdout, "\nOwn query set: agent-default. "+ownQuerySetRule+"\n")

	_, err = run("set-query-set", roleJourneyPerson, "--query-set", "no-such-set", "--justification", roleJourneyJustification)
	require.ErrorContains(t, err, "INVALID_QUERY_SET")

	assert.Equal(t, "Account "+roleJourneyPerson+" has no own query set; the sets of its roles apply\n",
		mustRun("set-query-set", roleJourneyPerson, "--remove", "--justification", roleJourneyJustification))
	assert.Equal(t, "Account "+roleJourneyPerson+" has no own query set: the sets of its roles count.\n",
		mustRun("show-query-set", roleJourneyPerson))
	stdout, stderr, err = c.runRole(t, "assigned", "--account", roleJourneyPerson)
	require.NoError(t, err, stderr)
	assert.NotContains(t, stdout, "Own query set")
	assert.Len(t, c.auditEntries(t, "subject.query_set_change", func(*business.AuditEntry) bool { return true }), 2)

	_, err = run("show-query-set", "nobody-here")
	require.EqualError(t, err, `account "nobody-here" not found`)
}
