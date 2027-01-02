// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cfgis/cfgms/features/workflow"
)

// TestAnsweredTrigger_FiltersACopy: an answer that may not name workflows carries the
// publication without names and no error detail; the trigger it was made from keeps both.
func TestAnsweredTrigger_FiltersACopy(t *testing.T) {
	state := &workflow.PublicationState{Reason: workflow.PublicationReasonCallsNotBound,
		PublishFirst: []workflow.CalledVersion{{Name: "child"}}, Message: "names child"}
	run := FireRun{Tenant: "c1", ExecutionID: "e1", ErrorReason: FireReasonStepNotPermitted, ErrorDetail: "step \"call-child\""}
	held := &Trigger{TenantID: "tenant-a", LastFire: &FireRecord{Publication: state, Runs: []FireRun{run}},
		RecentFires: []FireRecord{{Publication: state}}}

	got := answeredTrigger(held, func(string) bool { return false })
	assert.Empty(t, got.LastFire.Publication.PublishFirst)
	assert.Equal(t, []FireRun{{Tenant: "c1", ExecutionID: "e1", ErrorReason: FireReasonStepNotPermitted}}, got.LastFire.Runs)
	assert.Nil(t, got.RecentFires)
	assert.Same(t, state, held.LastFire.Publication)
	assert.Equal(t, []FireRun{run}, held.LastFire.Runs)
	assert.Len(t, held.RecentFires, 1)
	assert.Equal(t, []workflow.CalledVersion{{Name: "child"}}, state.PublishFirst)

	unset := NewAPIHandler(nil).namesFor(nil)
	assert.True(t, unset("tenant-a"))
	assert.Same(t, state, visibleState(unset, "tenant-a", state))
	assert.Nil(t, visibleState(unset, "tenant-a", nil))
}
