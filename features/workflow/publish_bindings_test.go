// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package workflow

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const bindingsTenant = "tenant-a"

func bindingsLibrary(t *testing.T) *script.TenantScriptRepository {
	t.Helper()
	repo, err := script.NewTenantScriptRepository(pkgtesting.SetupTestStorage(t).GetConfigStore())
	require.NoError(t, err)
	return repo
}

func publishLibraryScript(t *testing.T, repo *script.TenantScriptRepository, id, version, content string) {
	t.Helper()
	_, err := repo.Publish(context.Background(), bindingsTenant, script.PublishInput{
		Metadata: script.PublishMetadata{ID: id, Name: "Script " + id, Version: version,
			Platform: []string{"linux"}, Shell: script.ShellBash},
		Content: content,
	}, script.PublishOptions{BeforeStore: func(*script.VersionedScript) error { return nil }})
	require.NoError(t, err)
}

func boundScriptStep(name, id, version string) Step {
	return Step{Name: name, Type: StepTypeScript,
		Config: map[string]interface{}{"script_id": id, "script_version": version}}
}

func TestResolveScriptBindings_ResolvesNestedAndDedups(t *testing.T) {
	repo := bindingsLibrary(t)
	publishLibraryScript(t, repo, "alpha", "1.0.0", "#!/bin/bash\necho alpha\n")
	publishLibraryScript(t, repo, "beta", "2.0.0", "#!/bin/bash\necho beta\n")

	vw := versionOf(Workflow{Name: "wf", Steps: []Step{
		boundScriptStep("a", "alpha", "1.0.0"),
		{Name: "wrap", Type: StepTypeSequential, Steps: []Step{
			boundScriptStep("b", "beta", "2.0.0"),
			boundScriptStep("a-again", "alpha", "1.0.0"),
		}},
	}}, 1)
	bindings, err := ResolveScriptBindings(bindingsTenant, vw, repo)
	require.NoError(t, err)
	require.Len(t, bindings, 2, "one binding per distinct (id, version)")

	for _, ref := range [][2]string{{"alpha", "1.0.0"}, {"beta", "2.0.0"}} {
		vs, err := repo.GetForTenant(bindingsTenant, ref[0], ref[1])
		require.NoError(t, err)
		got, ok := FindScriptBinding(bindings, ref[0], ref[1])
		require.True(t, ok)
		assert.Equal(t, script.ScriptApprovalHash(bindingsTenant, vs), got.ApprovalHash)
	}
}

func TestResolveScriptBindings_Refusals(t *testing.T) {
	repo := bindingsLibrary(t)
	publishLibraryScript(t, repo, "alpha", "1.0.0", "#!/bin/bash\necho alpha\n")

	cases := map[string]Step{
		"missing id":      boundScriptStep("s", "", "1.0.0"),
		"missing version": boundScriptStep("s", "alpha", ""),
		"unknown script":  boundScriptStep("s", "ghost", "1.0.0"),
		"unknown version": boundScriptStep("s", "alpha", "9.9.9"),
		"latest alias":    boundScriptStep("s", "alpha", "latest"),
		"nested missing":  {Name: "wrap", Type: StepTypeSequential, Steps: []Step{boundScriptStep("s", "alpha", "")}},
	}
	for name, step := range cases {
		t.Run(name, func(t *testing.T) {
			vw := versionOf(Workflow{Name: "wf", Steps: []Step{step}}, 1)
			bindings, err := ResolveScriptBindings(bindingsTenant, vw, repo)
			assert.Nil(t, bindings)
			assert.True(t, errors.Is(err, ErrScriptReferenceUnresolved), "got %v", err)
		})
	}

	t.Run("other tenant library", func(t *testing.T) {
		vw := versionOf(Workflow{Name: "wf", Steps: []Step{boundScriptStep("s", "alpha", "1.0.0")}}, 1)
		_, err := ResolveScriptBindings("tenant-b", vw, repo)
		assert.True(t, errors.Is(err, ErrScriptReferenceUnresolved))
	})
	t.Run("no resolver with a script step", func(t *testing.T) {
		vw := versionOf(Workflow{Name: "wf", Steps: []Step{boundScriptStep("s", "alpha", "1.0.0")}}, 1)
		_, err := ResolveScriptBindings(bindingsTenant, vw, nil)
		assert.True(t, errors.Is(err, ErrScriptReferenceUnresolved))
	})
}

func TestResolveScriptBindings_NoScriptStepsNeedsNoResolver(t *testing.T) {
	bindings, err := ResolveScriptBindings(bindingsTenant, publishSample(), nil)
	require.NoError(t, err)
	assert.Nil(t, bindings)
}

// Script steps are found wherever the engine runs a step: try, catch and finally
// blocks, switch cases and default, an error-handling fallback and a fan-out worker.
func TestResolveScriptBindings_FindsEveryNestedLocation(t *testing.T) {
	repo := bindingsLibrary(t)
	ids := []string{"in-try", "in-catch", "in-finally", "in-case", "in-default", "in-fallback", "in-worker"}
	for _, id := range ids {
		publishLibraryScript(t, repo, id, "1.0.0", "#!/bin/bash\necho "+id+"\n")
	}
	fallback := boundScriptStep("fb", "in-fallback", "1.0.0")

	vw := versionOf(Workflow{Name: "wf", Steps: []Step{
		{Name: "tc", Type: StepTypeTry, Try: &TryConfig{
			Try:     []Step{boundScriptStep("t", "in-try", "1.0.0")},
			Catch:   []CatchBlock{{Steps: []Step{boundScriptStep("c", "in-catch", "1.0.0")}}},
			Finally: []Step{boundScriptStep("f", "in-finally", "1.0.0")},
		}},
		{Name: "sw", Type: StepTypeSwitch, Switch: &SwitchConfig{
			Variable: "v",
			Cases:    []SwitchCase{{Value: "a", Steps: []Step{boundScriptStep("k", "in-case", "1.0.0")}}},
			Default:  []Step{boundScriptStep("d", "in-default", "1.0.0")},
		}},
		{Name: "eh", Type: StepTypeDelay, ErrorHandling: &ErrorHandlingConfig{FallbackStep: &fallback}},
		{Name: "fan", Type: StepTypeFanOut, FanOut: &FanOutConfig{
			DataSource:     "items",
			WorkerTemplate: boundScriptStep("w", "in-worker", "1.0.0"),
		}},
	}}, 1)

	bindings, err := ResolveScriptBindings(bindingsTenant, vw, repo)
	require.NoError(t, err)
	require.Len(t, bindings, len(ids))
	for _, id := range ids {
		_, ok := FindScriptBinding(bindings, id, "1.0.0")
		assert.True(t, ok, "binding for %s", id)
	}
}
