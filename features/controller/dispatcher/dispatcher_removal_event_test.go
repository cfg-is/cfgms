// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package dispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// A steward.remove is sent outside the queue: its completion is not the
// dispatcher's. A queued one and any other completion still are.
func TestDispatcher_AnswersUnqueuedRemoval(t *testing.T) {
	q := newTestQueue(t, nil)
	log := logging.NewCapturingLogger()
	d, err := New(&Config{Queue: q, ControlPlane: &testControlPlane{}, PollInterval: 24 * time.Hour, Logger: log})
	require.NoError(t, err)
	require.NoError(t, q.QueueExecution("dev-1", queuedExec("queued", "")))

	event := func(verb string) *controlplaneTypes.Event {
		return &controlplaneTypes.Event{Type: controlplaneTypes.EventScriptCompleted, StewardID: "dev-1",
			Details: map[string]interface{}{"verb": verb, "execution_id": "x"}}
	}
	assert.True(t, d.answersUnqueuedRemoval(event("steward.remove"), "dev-1", "removal-1"))
	assert.False(t, d.answersUnqueuedRemoval(event("steward.remove"), "dev-1", "queued"))
	assert.False(t, d.answersUnqueuedRemoval(event("service.stop"), "dev-1", "removal-1"))
	assert.False(t, d.answersUnqueuedRemoval(event(""), "dev-1", "removal-1"))
	assert.NoError(t, d.handleCompletionEvent(context.Background(), event("steward.remove")))
	assert.Zero(t, log.ErrorCount())
}
