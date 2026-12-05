// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package nodes

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
)

// A script run is never given an API key. A script step config that still sets
// generate_api_key or api_key_ttl, with any value, is refused on every script step
// path (unrestricted, restricted and published) before anything is started or
// queued (workflow.CheckScriptStepAPIKey; its unit tests are in package workflow).
// These tests run the real step executor, execution queue, tenant script
// library (over real storage) and fleet query.

const wantAPIKeyRefusal = `script step sets %q: a script run is never given an API key; a script reaches the cfg API only through the steward relay (CFGMS_API_SOCKET) with the access granted to its run`

// apiKeyStepValues are the removed keys with values that would have asked for no
// key at all: the refusal does not depend on the value.
var apiKeyStepValues = []struct {
	key   string
	value interface{}
}{
	{"generate_api_key", false},
	{"api_key_ttl", 0},
}

func apiKeyStep(key string, value interface{}) workflow.Step {
	return workflow.Step{Name: "collect", Type: workflow.StepTypeScript, Config: map[string]interface{}{
		"script_id": "inventory", "script_version": "1.0.0", "devices": []interface{}{rsDevice},
		key: value,
	}}
}

func apiKeyExecution() *workflow.WorkflowExecution {
	return &workflow.WorkflowExecution{
		ID: "exec-1", TenantID: rsRunTenant,
		StepResults: map[string]workflow.StepResult{}, Variables: map[string]interface{}{}, Done: make(chan struct{}),
	}
}

// requireAPIKeyRefusal asserts the step failed with the relay-naming refusal for key
// and left nothing started or queued.
func requireAPIKeyRefusal(t *testing.T, f *restrictedFixture, key string, res workflow.StepResult, err error) {
	t.Helper()
	require.ErrorIs(t, err, workflow.ErrScriptAPIKeyRemoved)
	assert.EqualError(t, err, fmt.Sprintf(wantAPIKeyRefusal, key))
	assert.Equal(t, workflow.StatusFailed, res.Status)
	assert.Equal(t, err.Error(), res.Error)
	assert.Zero(t, f.queued(), "a refused step queues nothing")
	assert.Empty(t, f.monitor.ListExecutions(""), "a refused step starts no execution")
}

// An unrestricted, unpublished step executor refuses the step before the queue.
// The same step without the key queues, so the refusal is the key's.
func TestScriptStepExecutor_RefusesAPIKeyConfig(t *testing.T) {
	for _, tc := range apiKeyStepValues {
		t.Run(tc.key, func(t *testing.T) {
			f := newRestrictedFixture(t)
			f.put(t, rsRunTenant, "inventory", "echo ok\n")

			res, err := f.executor().ExecuteStep(context.Background(), apiKeyStep(tc.key, tc.value), apiKeyExecution())
			requireAPIKeyRefusal(t, f, tc.key, res, err)

			step := apiKeyStep(tc.key, tc.value)
			delete(step.Config, tc.key)
			res, err = f.executor().ExecuteStep(context.Background(), step, apiKeyExecution())
			require.NoError(t, err)
			assert.Equal(t, workflow.StatusCompleted, res.Status)
			assert.Equal(t, 1, f.queued())
		})
	}
}

// The step of a restricted (grant) execution reports the same relay-naming
// refusal, before the approver is asked.
func TestRestrictedStepExecutor_RefusesAPIKeyConfig(t *testing.T) {
	for _, tc := range apiKeyStepValues {
		t.Run(tc.key, func(t *testing.T) {
			f := newRestrictedFixture(t)
			f.put(t, rsOwnerTenant, "inventory", "echo ok\n")
			exec := apiKeyExecution()
			exec.Restricted = &workflow.RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: rsOwnerTenant}

			res, err := f.executor().ExecuteStep(context.Background(), apiKeyStep(tc.key, tc.value), exec)

			requireAPIKeyRefusal(t, f, tc.key, res, err)
			assert.Zero(t, f.approver.askedCount(), "the approver is not asked about a refused step")
		})
	}
}

// The step of a publication-verified execution reports the same refusal.
func TestPublishedStepExecutor_RefusesAPIKeyConfig(t *testing.T) {
	for _, tc := range apiKeyStepValues {
		t.Run(tc.key, func(t *testing.T) {
			f := newRestrictedFixture(t)
			f.put(t, rsRunTenant, "inventory", "echo ok\n")
			exec := apiKeyExecution()
			exec.PublicationVerified = true

			res, err := f.executor().ExecuteStep(context.Background(), apiKeyStep(tc.key, tc.value), exec)

			requireAPIKeyRefusal(t, f, tc.key, res, err)
		})
	}
}

// A published workflow run through the real engine fails at a step that sets
// generate_api_key, and queues nothing.
func TestPublished_StepWithAPIKeyConfigFailsTheRun(t *testing.T) {
	f := newPublishedFixture(t)
	step := publishedStep("collect", "inventory")
	step.Config["generate_api_key"] = true
	vw := &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "api-key", Steps: []workflow.Step{step}},
	}
	f.publisher.publish(t, rsRunTenant, vw)

	exec, err := f.start(t, vw)
	require.NoError(t, err)
	waitExecution(t, exec)

	assert.Equal(t, workflow.StatusFailed, exec.GetStatus())
	assert.Contains(t, exec.GetError(), "steward relay (CFGMS_API_SOCKET)")
	assert.Zero(t, f.queued(), "the refused step queues nothing")
}
