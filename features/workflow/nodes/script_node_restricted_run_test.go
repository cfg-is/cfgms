// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package nodes

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
)

// The script step of a script's built-in one-step workflow run under an automation
// grant (Epic #6900): a restricted step that reads its targets and parameter values
// from the run inputs. It runs only in that workflow, only the content whose approval
// hash it pins, and binds the run inputs without changing the node. These tests run
// the real queue, monitor, tenant library and fleet query.

// restrictedRunNode is the restricted script step of the built-in workflow of the
// owner's "inventory" script, run in the run tenant with the admitted run inputs.
func restrictedRunNode(t *testing.T, f *restrictedFixture, inputs map[string]interface{}) *ScriptNode {
	t.Helper()
	vs := f.put(t, rsOwnerTenant, "inventory", "echo ok\n", siteParam(true),
		script.ScriptParameter{Name: "zone", Type: "string", Required: true})
	vw, err := workflow.BuildScriptRunWorkflow(rsOwnerTenant, vs)
	require.NoError(t, err)
	require.NoError(t, validateRestrictedStepConfig(vw.Steps[0].Config))
	cfg, err := parseScriptStepConfig(vw.Steps[0].Config)
	require.NoError(t, err)
	require.Equal(t, script.ScriptApprovalHash(rsOwnerTenant, vs), cfg.ScriptApprovalHash)
	n := f.node(cfg, dnaFleet(twoSiteDevices()))
	n.runInputs = inputs
	n.origin = runStepOrigin{executionID: "exec-1", workflowName: vw.Name}
	return n
}

func TestRestrictedRunStep_QueuesThePinnedVersionAndARepeatBehavesTheSame(t *testing.T) {
	f := newRestrictedFixture(t)
	n := restrictedRunNode(t, f, map[string]interface{}{"targets": "id:" + paramDeviceA, "param_zone": "eu"})
	runs := f.serveSteward(t, paramDeviceA, "ok")

	for i := 0; i < 2; i++ {
		out, err := n.Execute(context.Background(), workflow.NodeInput{})
		require.NoError(t, err, "execute %d", i)
		require.True(t, out.Success, out.Error)
		run := receive(t, runs)
		require.NoError(t, run.prepErr)
		assert.Equal(t, map[string]string{"site": "site-a", "zone": "eu"}, run.entry.Parameters, "execute %d", i)
		assert.Equal(t, rsOwnerTenant, run.entry.Metadata[script.MetaPinOwnerTenant])
		// The binding was made on a copy: the node's own config is unchanged.
		assert.Nil(t, n.config.Parameters, "execute %d", i)
		assert.Nil(t, n.config.DeviceFilter, "execute %d", i)
	}
	assert.Empty(t, f.queue.PeekForDevice(paramDeviceB))
}

func TestRestrictedRunStep_RefusesWithoutThePinnedApprovalHash(t *testing.T) {
	inputs := map[string]interface{}{"targets": "all", "param_zone": "eu"}

	t.Run("missing", func(t *testing.T) {
		f := newRestrictedFixture(t)
		n := restrictedRunNode(t, f, inputs)
		n.config.ScriptApprovalHash = ""
		_, err := n.Execute(context.Background(), workflow.NodeInput{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "script_approval_hash")
		assert.Zero(t, f.approver.askedCount(), "refused before the approver is asked")
		assert.Zero(t, f.queued())
	})

	t.Run("different", func(t *testing.T) {
		f := newRestrictedFixture(t)
		n := restrictedRunNode(t, f, inputs)
		vs, err := f.repo.GetForTenant(rsOwnerTenant, "inventory", "1.0.0")
		require.NoError(t, err)
		n.config.ScriptApprovalHash = script.ScriptApprovalHash("another-tenant", vs)
		_, err = n.Execute(context.Background(), workflow.NodeInput{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "the approved content differs")
		assert.Zero(t, f.queued())
	})

	// A nearer library of the run tenant's chain holding the same id and version is
	// what the approver resolves and approves; it is not the content the step pins.
	t.Run("a nearer library's copy is approved", func(t *testing.T) {
		f := newRestrictedFixture(t)
		n := restrictedRunNode(t, f, inputs)
		f.put(t, rsRunTenant, "inventory", "echo shadow\n", siteParam(true),
			script.ScriptParameter{Name: "zone", Type: "string", Required: true})
		f.approver.owner = rsRunTenant
		_, err := n.Execute(context.Background(), workflow.NodeInput{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "the approved content differs")
		assert.Zero(t, f.queued())
	})
}

// A step that pins an approval hash and reads no run inputs (a stored grant workflow
// may carry the key) runs only a decision with that hash too.
func TestRestrictedNode_PinnedApprovalHashIsComparedWithoutRunInputs(t *testing.T) {
	f := newRestrictedFixture(t)
	vs := f.put(t, rsOwnerTenant, "inventory", "echo ok\n")
	cfg := f.config("1.0.0")
	cfg.ScriptApprovalHash = script.ScriptApprovalHash(rsRunTenant, vs)
	n := f.node(cfg, fleetOf(map[string]string{rsDevice: rsRunTenant}))

	_, err := n.Execute(context.Background(), workflow.NodeInput{})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "the approved content differs")
	assert.Zero(t, f.queued())
}

// A stored workflow run under a grant never lets the grant's caller choose targets
// and parameter values: the run-input keys are accepted only in the built-in workflow.
func TestRestrictedRunStep_RefusedOutsideTheBuiltInWorkflow(t *testing.T) {
	for _, name := range []string{"nightly-inventory", workflow.ScriptRunWorkflowName("another-script")} {
		f := newRestrictedFixture(t)
		n := restrictedRunNode(t, f, map[string]interface{}{"targets": "all", "param_zone": "eu"})
		n.origin.workflowName = name

		_, err := n.Execute(context.Background(), workflow.NodeInput{})

		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "only in the built-in workflow of its script", name)
		assert.Zero(t, f.approver.askedCount(), name)
		assert.Zero(t, f.queued(), name)
	}
}

// Devices, a filter or parameter values next to target_input are refused through the
// restricted Execute path, with nothing queued.
func TestRestrictedRunStep_MixedTargetsOrParametersQueueNothing(t *testing.T) {
	for name, mutate := range map[string]func(c *ScriptStepConfig){
		"devices":    func(c *ScriptStepConfig) { c.Devices = []string{paramDeviceA} },
		"parameters": func(c *ScriptStepConfig) { c.Parameters = map[string]string{"zone": "us"} },
		"filter":     func(c *ScriptStepConfig) { c.DeviceFilter = &fleet.Filter{Status: "online"} },
	} {
		f := newRestrictedFixture(t)
		n := restrictedRunNode(t, f, map[string]interface{}{"targets": "all", "param_zone": "eu"})
		mutate(n.config)

		out, err := n.Execute(context.Background(), workflow.NodeInput{})

		require.Error(t, err, name)
		assert.False(t, out.Success, name)
		assert.Contains(t, err.Error(), "only from the run inputs", name)
		assert.Zero(t, f.queued(), name)
	}
}
