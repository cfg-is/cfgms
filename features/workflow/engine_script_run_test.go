// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/logging"
)

// Run now of a library script (Epic #6900): the one-step workflow of a script version
// adds nothing to it, so the engine admits it on the strength of the script version's
// own publication, which a ScriptRunVerifier decides (the controller supplies one).
// These tests drive the real engine with a verifier that rebuilds the workflow from a
// real script version, as the controller's does.

const scriptRunTestHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// scriptRunVerifierFor is a verifier that knows one script version: it rebuilds the
// workflow from vs and answers its hash and binding while published is true. owner
// records the tenant the engine asked it to verify in.
func scriptRunVerifierFor(t *testing.T, vs *script.VersionedScript, published *atomic.Bool, owner *atomic.Value) ScriptRunVerifier {
	t.Helper()
	return func(ctx context.Context, vw *VersionedWorkflow) (*ScriptRunPublication, error) {
		owner.Store(PublicationTenant(ctx))
		if !published.Load() {
			return nil, errors.New("the script version is not published")
		}
		built, err := BuildScriptRunWorkflow(scriptRunTestOwner, vs)
		if err != nil {
			return nil, err
		}
		hash, err := CanonicalWorkflowHash(built)
		if err != nil {
			return nil, err
		}
		return &ScriptRunPublication{ContentHash: hash, Bindings: []ScriptBinding{{
			ScriptID: vs.Metadata.ID, ScriptVersion: vs.Metadata.Version.String(), ApprovalHash: scriptRunTestHash}}}, nil
	}
}

type scriptRunHarness struct {
	*publicationHarness
	vs        *script.VersionedScript
	built     *VersionedWorkflow
	published *atomic.Bool
	owner     *atomic.Value
}

func newScriptRunHarness(t *testing.T) *scriptRunHarness {
	t.Helper()
	vs := runScript("1.0.0", script.ScriptParameter{Name: "zone", Type: "string"})
	built, err := BuildScriptRunWorkflow(scriptRunTestOwner, vs)
	require.NoError(t, err)
	h := &scriptRunHarness{vs: vs, built: built, published: &atomic.Bool{}, owner: &atomic.Value{}}
	h.published.Store(true)
	h.publicationHarness = newPublicationHarness(t, WithScriptRunVerifier(scriptRunVerifierFor(t, vs, h.published, h.owner)))
	return h
}

func scriptRunTestInputs() map[string]interface{} {
	return map[string]interface{}{ScriptRunTargetsInput: "all", ScriptRunParamInputPrefix + "zone": "eu"}
}

func (h *scriptRunHarness) startOwned(owner string) (*WorkflowExecution, error) {
	ctx := WithExecutingVersionOwnedBy(tenantCtx(), h.built, owner)
	if owner != "" {
		ctx = WithRunRecord(ctx, RunRecord{OwnerTenant: owner})
	}
	return runEdited(h.engine, ctx, h.built.Workflow, scriptRunTestInputs())
}

func TestScriptRun_VerifiedByTheScriptRunVerifier(t *testing.T) {
	h := newScriptRunHarness(t)

	exec, err := h.startOwned("")
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 10*time.Second)

	hash, err := CanonicalWorkflowHash(h.built)
	require.NoError(t, err)
	assert.True(t, exec.PublicationVerified)
	assert.Equal(t, []ScriptBinding{{ScriptID: "probe", ScriptVersion: "1.0.0", ApprovalHash: scriptRunTestHash}}, exec.PublishedScripts)
	assert.Equal(t, hash, exec.PublishedContentHash)
	assert.Equal(t, "1.0.0", exec.PublishedVersion)
	assert.Equal(t, int32(1), h.scripts.runs.Load())
	assert.Equal(t, int32(0), h.verifies.Load(), "a script-run workflow is never checked against a stored Publication")
	assert.Equal(t, approvalTestTenant, h.owner.Load(), "verified in the run tenant when it owns the script")
}

func TestScriptRun_VerifiedInTheOwnerTenantOfTheScript(t *testing.T) {
	h := newScriptRunHarness(t)

	exec, err := h.startOwned("msp-parent")
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 10*time.Second)

	assert.True(t, exec.PublicationVerified)
	assert.Equal(t, "msp-parent", h.owner.Load())
}

func TestScriptRun_UnpublishedScriptVersionIsRefusedBeforeAnyStep(t *testing.T) {
	h := newScriptRunHarness(t)
	h.published.Store(false)

	_, err := h.startOwned("")
	require.ErrorIs(t, err, ErrScriptStepNotRestricted)
	assert.Equal(t, int32(0), h.scripts.runs.Load())
}

func TestScriptRun_RefusedWithoutAVerifierEvenWithAStoredPublication(t *testing.T) {
	// A stored script-run version carrying a valid WebAuthn Publication is ignored: the
	// name is verified only by the script-run verifier.
	h := newPublicationHarness(t)
	vs := runScript("1.0.0")
	built, err := BuildScriptRunWorkflow(scriptRunTestOwner, vs)
	require.NoError(t, err)
	h.publisher.publish(t, built)

	_, err = runEdited(h.engine, WithExecutingVersion(tenantCtx(), built), built.Workflow,
		map[string]interface{}{ScriptRunTargetsInput: "all"})
	require.ErrorIs(t, err, ErrScriptStepNotRestricted)
	assert.Equal(t, int32(0), h.verifies.Load())
	assert.Equal(t, int32(0), h.scripts.runs.Load())
}

func TestScriptRun_ContentThatIsNotTheScriptVersionsIsRefused(t *testing.T) {
	cases := map[string]func(vw *VersionedWorkflow){
		// The executing version is not what the verifier builds from the script version.
		"edited description": func(vw *VersionedWorkflow) { vw.Description = "something else" },
		"other step config": func(vw *VersionedWorkflow) {
			vw.Steps = CloneSteps(vw.Steps)
			vw.Steps[0].Config["script_version"] = "1.0.1"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h := newScriptRunHarness(t)
			vw := *h.built
			vw.Steps = CloneSteps(h.built.Steps)
			mutate(&vw)
			_, err := runEdited(h.engine, WithExecutingVersion(tenantCtx(), &vw), vw.Workflow, scriptRunTestInputs())
			require.ErrorIs(t, err, ErrScriptStepNotRestricted)
			assert.Equal(t, int32(0), h.scripts.runs.Load())
		})
	}

	t.Run("run inputs other than the version's", func(t *testing.T) {
		h := newScriptRunHarness(t)
		wf := h.built.Workflow
		wf.Inputs = append([]InputSpec{}, wf.Inputs...)
		wf.Inputs = append(wf.Inputs, InputSpec{Name: "extra", Type: InputTypeString})
		_, err := runEdited(h.engine, WithExecutingVersion(tenantCtx(), h.built), wf, scriptRunTestInputs())
		require.ErrorIs(t, err, ErrScriptStepNotRestricted)
	})

	t.Run("verifier hash other than the version's", func(t *testing.T) {
		vs := runScript("1.0.0")
		built, err := BuildScriptRunWorkflow(scriptRunTestOwner, vs)
		require.NoError(t, err)
		h := newPublicationHarness(t, WithScriptRunVerifier(func(context.Context, *VersionedWorkflow) (*ScriptRunPublication, error) {
			return &ScriptRunPublication{ContentHash: scriptRunTestHash}, nil
		}))
		_, err = runEdited(h.engine, WithExecutingVersion(tenantCtx(), built), built.Workflow,
			map[string]interface{}{ScriptRunTargetsInput: "all"})
		require.ErrorIs(t, err, ErrScriptStepNotRestricted)
	})
}

func TestScriptRun_OtherWorkflowsNeverReachTheScriptRunVerifier(t *testing.T) {
	var asked atomic.Int32
	h := newPublicationHarness(t, WithScriptRunVerifier(func(context.Context, *VersionedWorkflow) (*ScriptRunPublication, error) {
		asked.Add(1)
		return &ScriptRunPublication{}, nil
	}))
	vw := versionOf(Workflow{Name: "published", Steps: []Step{scriptStep("s")}}, 1)

	_, err := h.start(vw)
	require.ErrorIs(t, err, ErrScriptStepNotRestricted, "an unpublished ordinary workflow stays refused")
	assert.Equal(t, int32(0), asked.Load())

	h.publisher.publish(t, vw)
	h.run(t, vw)
	assert.Equal(t, int32(0), asked.Load())
}

// A script-run workflow is derived from the script library for a run of its own and is
// never composed into another workflow: a workflow step naming one is refused before any
// resolver or registry is read.
func TestScriptRun_NeverComposedIntoAnotherWorkflow(t *testing.T) {
	engine := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	var asked atomic.Int32
	engine.SetWorkflowResolver(func(_ context.Context, _, name string) (*VersionedWorkflow, error) {
		asked.Add(1)
		return &VersionedWorkflow{Workflow: Workflow{Name: name, Steps: []Step{{Name: "pause", Type: StepTypeDelay,
			Delay: &DelayConfig{Duration: time.Millisecond}}}}}, nil
	})
	name := ScriptRunWorkflowName("probe")
	_, _, err := engine.loadWorkflowByName(context.Background(), &WorkflowExecution{TenantID: "acme-corp"}, name)
	require.Error(t, err)

	outer := Workflow{Name: "outer", Steps: []Step{{Name: "call", Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowName: name}}}}
	execution, err := runEdited(engine, tenantContext("acme-corp"), outer, nil)
	require.NoError(t, err)
	assert.Equal(t, StatusFailed, waitForTerminal(t, engine, execution.ID).Status)
	assert.Equal(t, int32(0), asked.Load(), "no stored script-run version is read")
}
