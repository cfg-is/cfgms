// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	controllersvc "github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// The values that the run variables have in these tests. Each is unusual enough to be found
// wherever it is written, and none is found in another.
const (
	valueSteward = "steward-value"
	valueVM      = "machine-value"
	valueCluster = "cluster-value"
	valueGroup   = "group-value"
	valueOther   = "other-value"
	valuePath    = "folder-of-path-value/name-of-path-value"
	valueZone    = "zone-value"
	valueRefused = "refused-value"
	valueDamaged = "damaged-value"
	valueNumber  = 48215577
)

func everyValue() []string {
	return []string{valueSteward, valueVM, valueCluster, valueGroup, valueOther, "-of-path-value", valueZone,
		valueRefused, valueDamaged, strconv.Itoa(valueNumber)}
}

// valueStepCase is one step of one of the executors here. shown are the values that are
// names of stored objects of the run tenant, which the services (not the engine) name in
// the log.
type valueStepCase struct {
	name   string
	config map[string]interface{} // the config of the step, which its author writes
	vars   map[string]interface{}
	shown  []string
	fails  string
}

// stepVars are the variables of a step that succeeds, with changes.
func stepVars(changes map[string]interface{}) map[string]interface{} {
	vars := map[string]interface{}{
		"tenant_id": rsRunTenant, "steward_id": valueSteward, "vm_name": valueVM,
		"cluster_name": valueCluster, "resource_group_name": valueGroup,
	}
	for name, value := range changes {
		vars[name] = value
	}
	return vars
}

// storeValueConfigs stores the device config that the steps change, and configs that a step
// cannot change or cannot read.
func storeValueConfigs(t *testing.T, sm *interfaces.StorageManager) {
	t.Helper()
	store := sm.GetConfigStore()
	vm := stewardtypes.ResourceConfig{Name: valueVM, Module: "hyperv.vm", Config: map[string]interface{}{"memory_mb": 2048}}
	other := vm
	other.Config = map[string]interface{}{"memory_mb": 4096}
	storeInitialStewardConfig(t, store, rsRunTenant, valueSteward, minimalStewardCfg(valueSteward, []stewardtypes.ResourceConfig{vm}))
	storeInitialStewardConfig(t, store, rsRunTenant, valueRefused,
		minimalStewardCfg(valueRefused, []stewardtypes.ResourceConfig{vm, {Name: "x", Module: "Not A Module"}}))
	for _, namespace := range []string{"stewards", "cluster-policies"} {
		require.NoError(t, store.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
			Key:  &cfgconfig.ConfigKey{TenantID: rsRunTenant, Namespace: namespace, Name: valueDamaged},
			Data: []byte("resources: " + valueDamaged), Format: cfgconfig.ConfigFormatYAML,
		}))
	}
	storeClusterConfig(t, store, rsRunTenant, "conflict-"+valueOther, minimalStewardCfg("c", []stewardtypes.ResourceConfig{other}))
}

func setHARoleCases() []valueStepCase {
	matched := []string{valueSteward}
	return []valueStepCase{
		{name: "ok", vars: stepVars(nil), shown: matched},
		{name: "steward without a config", vars: stepVars(map[string]interface{}{"steward_id": valueOther}), fails: "steward_id"},
		{name: "steward with a slash", vars: stepVars(map[string]interface{}{"steward_id": valuePath}), fails: "steward_id"},
		{name: "machine without a resource", vars: stepVars(map[string]interface{}{"vm_name": valueOther}), fails: "vm_name"},
		{name: "config refused", vars: stepVars(map[string]interface{}{"steward_id": valueRefused}), fails: "INVALID_MODULE_NAME"},
		{name: "config is no YAML", vars: stepVars(map[string]interface{}{"steward_id": valueDamaged}), fails: "not readable YAML"},
		{name: "another tenant", vars: stepVars(map[string]interface{}{"tenant_id": valueOther}), fails: "tenant_id"},
		{name: "no text", vars: stepVars(map[string]interface{}{"vm_name": valueNumber}), fails: "vm_name"},
		{name: "missing", vars: map[string]interface{}{"steward_id": valueSteward}, fails: "vm_name"},
	}
}

func moveResourceCases() []valueStepCase {
	return append(setHARoleCases(),
		valueStepCase{name: "cluster with a slash", vars: stepVars(map[string]interface{}{"cluster_name": valuePath}), fails: "cluster_name"},
		valueStepCase{name: "cluster config is no YAML", vars: stepVars(map[string]interface{}{"cluster_name": valueDamaged}), fails: "not readable YAML"},
		valueStepCase{name: "conflict", vars: stepVars(map[string]interface{}{"cluster_name": "conflict-" + valueOther}), fails: "manual reconciliation"},
	)
}

// The health step reads its config only: no variable of the run is an input of it.
func ringHealthCases() []valueStepCase {
	return []valueStepCase{
		{name: "ok", config: map[string]interface{}{"ring": "canary", "desired_version": "v2"}, vars: stepVars(nil)},
		{name: "no version", config: map[string]interface{}{"ring": "canary"}, vars: stepVars(nil), fails: "desired_version must not be empty"},
	}
}

// The steps that read or change a steward's configuration write no value of a run variable to
// the log or to the stored execution. The one exception is the name of a steward whose stored
// config the step found: the services name it when they store and deliver the config.
func TestConfigSteps_LogAndStoreNoRunValue(t *testing.T) {
	for kind, cases := range map[workflow.StepType][]valueStepCase{
		workflow.StepTypeSetHARole:             setHARoleCases(),
		workflow.StepTypeMoveResourceToCluster: moveResourceCases(),
		workflow.StepTypeQueryRingHealth:       ringHealthCases(),
	} {
		for _, tc := range cases {
			t.Run(string(kind)+"/"+tc.name, func(t *testing.T) {
				logDir := pkgtesting.LogToFile(t)
				sm := pkgtesting.SetupTestStorage(t)
				storeValueConfigs(t, sm)
				logger := logging.ForComponent("controller")
				configSvc := controllersvc.NewConfigurationServiceV2(logger, sm, nil)
				engine := workflow.NewEngine(nil, logger, nil, nil,
					NewRingHealthNodeExecutor(dnaFleet(map[string]map[string]string{paramDeviceA: {"deployment_ring": "canary"}}), nil),
					NewSetHARoleNodeExecutor(sm.GetConfigStore(), configSvc, nil),
					NewMoveResourceToClusterNodeExecutor(sm.GetConfigStore(), configSvc, nil),
					workflow.WithExecutionStore(sm.GetWorkflowExecutionStore()),
					everyStepPermission())
				t.Cleanup(engine.Shutdown)

				wf := workflow.Workflow{Name: "values", Steps: []workflow.Step{{Name: "checked", Type: kind, Config: tc.config}}}
				ctx := workflow.WithPermissionListOf(tenantCtx(), &workflow.VersionedWorkflow{Workflow: wf}, rsRunTenant)
				exec, err := engine.ExecuteWorkflow(ctx, wf, tc.vars)
				require.NoError(t, err)
				waitExecution(t, exec)
				assertRunShowsNoValue(t, sm, exec, logDir, tc)
			})
		}
	}
}

// runStepCases are script steps of a script run, which take their targets and parameter
// values from the run inputs. A device that the targets name is shown once it is found in
// the run tenant.
func runStepCases() []valueStepCase {
	inputs := func(targets string) map[string]interface{} {
		return map[string]interface{}{"targets": targets, "param_zone": valueZone}
	}
	return []valueStepCase{
		{name: "ok", vars: inputs("id:" + paramDeviceA)},
		{name: "device that is not here", vars: inputs("id:" + paramDeviceA + "," + valueOther), fails: "2 of 2"},
		{name: "device of another tenant", vars: inputs("id:" + paramDeviceA + "," + otherTenantDevice), fails: "2 of 2"},
		{name: "nothing matches", vars: inputs("id:" + valueOther), fails: "matched no device"},
		{name: "path", vars: inputs(valuePath), fails: "targets"},
		{name: "text before a colon", vars: inputs(valueOther + ":x"), fails: "not a device selector"},
		{name: "text after a term", vars: inputs("os:linux " + valueOther + ":x"), fails: "not a device selector"},
	}
}

// workflowScriptStepCases are script steps that a person writes in a workflow: the parameter
// values are in the config of the step, and the variables of the run are no input of it.
func workflowScriptStepCases() []valueStepCase {
	step := func(parameters map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"script_id": "restart", "script_version": "1.0.0",
			"devices": []interface{}{paramDeviceA}, "parameters": parameters}
	}
	return []valueStepCase{
		{name: "ok", config: step(map[string]interface{}{"zone": valueZone, "note": valueOther}), vars: stepVars(nil)},
		{name: "value that is not allowed", config: step(map[string]interface{}{"zone": valueRefused}), vars: stepVars(nil),
			fails: "is not one of its allowed values"},
		{name: "number that is not allowed", config: step(map[string]interface{}{"zone": valueNumber}), vars: stepVars(nil),
			fails: "is not one of its allowed values"},
		{name: "no value", config: step(map[string]interface{}{"note": valueOther}), vars: stepVars(nil), fails: "has no value from any source"},
	}
}

// Both forms of the script step write no run input and no parameter value to the log or to
// the stored execution.
func TestScriptStep_LogsAndStoresNoRunValue(t *testing.T) {
	for form, cases := range map[string][]valueStepCase{"run": runStepCases(), "workflow": workflowScriptStepCases()} {
		for _, tc := range cases {
			t.Run(form+"/"+tc.name, func(t *testing.T) {
				logDir := pkgtesting.LogToFile(t)
				f := newRunStepFixture(t, true)
				sm := pkgtesting.SetupTestStorage(t)
				f.engine = workflow.NewEngine(nil, logging.ForComponent("controller"), nil, nil, nil, nil, nil,
					workflow.WithExecutionStore(sm.GetWorkflowExecutionStore()),
					workflow.WithScriptStepExecutor(f.executor), workflow.WithPublicationVerifier(f.publisher.verifier()),
					workflow.WithScriptRunVerifier(f.scriptRunVerifier))
				t.Cleanup(f.engine.Shutdown)
				var vw *workflow.VersionedWorkflow
				if tc.config == nil {
					vw = f.publishedRunWorkflow(t)
				} else {
					vw = f.publishedScriptWorkflow(t, tc.config)
				}
				exec, err := f.start(vw, tc.vars)
				require.NoError(t, err)
				waitExecution(t, exec)
				assertRunShowsNoValue(t, sm, exec, logDir, tc)
				if tc.fails != "" {
					assert.NotContains(t, exec.GetError(), otherTenantDevice)
					f.assertNothingStarted(t)
				}
			})
		}
	}
}

// publishedScriptWorkflow stores the script "restart" and returns a published workflow whose
// one step runs it with config.
func (f *runStepFixture) publishedScriptWorkflow(t *testing.T, config map[string]interface{}) *workflow.VersionedWorkflow {
	t.Helper()
	f.put(t, rsRunTenant, "restart", "echo ok\n",
		script.ScriptParameter{Name: "zone", Type: "string", Required: true, AllowedValues: []string{valueZone}},
		script.ScriptParameter{Name: "note", Type: "string"})
	vw := &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "restarts", Steps: []workflow.Step{
			{Name: "checked", Type: workflow.StepTypeScript, Config: config}}},
		SemanticVersion: workflow.SemanticVersion{Major: 1},
	}
	f.publisher.publish(t, rsRunTenant, vw)
	return vw
}

// everyStepPermission gives each workflow version a list with every permission of a step.
func everyStepPermission() workflow.EngineOption {
	return workflow.WithContentPermissionLookup(func(context.Context, string, string, string, string) (bool, []string, error) {
		return true, workflow.StepPermissionIDs(), nil
	})
}

// Every step kind that the engine runs through an executor of this package has a case in the
// tests above. An engine without executors names such a kind in its refusal. A transform
// step is the one kind whose executor is not in this package.
func TestEveryInjectedStepKind_HasACase(t *testing.T) {
	cases := map[workflow.StepType]int{
		workflow.StepTypeSetHARole:             len(setHARoleCases()),
		workflow.StepTypeMoveResourceToCluster: len(moveResourceCases()),
		workflow.StepTypeQueryRingHealth:       len(ringHealthCases()),
		workflow.StepTypeScript:                min(len(runStepCases()), len(workflowScriptStepCases())),
	}
	f := newRunStepFixture(t, true)
	f.put(t, rsRunTenant, "restart", "echo ok\n")
	f.engine = workflow.NewEngine(nil, logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		workflow.WithPublicationVerifier(f.publisher.verifier()), everyStepPermission())
	t.Cleanup(f.engine.Shutdown)
	injected := map[workflow.StepType]bool{}
	var refused []workflow.StepType
	for _, value := range pkgtesting.StringConstants(t, "../types.go", "StepType") {
		kind := workflow.StepType(value)
		vw := &workflow.VersionedWorkflow{
			Workflow: workflow.Workflow{Name: "kinds", Steps: []workflow.Step{{Name: "checked", Type: kind,
				Config: map[string]interface{}{"script_id": "restart", "script_version": "1.0.0"}}}},
			SemanticVersion: workflow.SemanticVersion{Major: 1},
		}
		f.publisher.publish(t, rsRunTenant, vw)
		exec, err := f.start(vw, nil)
		if err != nil {
			// A step that calls workflows: the publication of this version does not verify.
			require.ErrorIs(t, err, workflow.ErrCallingVersionNotVerified, "step type %s", kind)
			refused = append(refused, kind)
			continue
		}
		waitExecution(t, exec)
		if strings.Contains(exec.GetError(), "executor not configured") {
			injected[kind] = true
		}
	}
	// The engine runs these kinds itself, so none of them needs a case here.
	assert.ElementsMatch(t, []workflow.StepType{workflow.StepTypeWorkflow, workflow.StepTypeErrorWorkflow,
		workflow.StepTypeComposite}, refused)
	require.True(t, injected[workflow.StepTypeTransform])
	delete(injected, workflow.StepTypeTransform)
	for kind := range injected {
		assert.NotZero(t, cases[kind], "step type %s has no case", kind)
	}
	assert.Len(t, injected, len(cases))
}

// assertRunShowsNoValue looks for the run values in the error of the run, in the stored
// execution and in each line of the log.
func assertRunShowsNoValue(t *testing.T, sm *interfaces.StorageManager, exec *workflow.WorkflowExecution, logDir string, tc valueStepCase) {
	t.Helper()
	if tc.fails == "" {
		require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	} else {
		require.Equal(t, workflow.StatusFailed, exec.GetStatus())
		assert.Contains(t, exec.GetError(), tc.fails)
	}
	record, err := sm.GetWorkflowExecutionStore().Get(context.Background(), rsRunTenant, exec.ID)
	require.NoError(t, err)
	for _, value := range everyValue() {
		assert.NotContains(t, exec.GetError(), value)
		assert.NotContains(t, string(record.Payload), value)
	}
	require.NoError(t, logging.GetGlobalLoggingManager().Flush(context.Background()))
	entries := pkgtesting.ReadLogEntries(t, logDir)
	require.NotEmpty(t, entries)
	for _, entry := range entries {
		line, err := json.Marshal(entry)
		require.NoError(t, err)
		text := string(line)
		fields, _ := entry["fields"].(map[string]interface{})
		if module, _ := fields["module"].(string); !strings.HasPrefix(module, "workflow") {
			for _, name := range tc.shown {
				text = strings.ReplaceAll(text, name, "")
			}
		}
		for _, value := range everyValue() {
			assert.NotContains(t, text, value)
		}
	}
}

// The error of a config store keeps a cause with a fixed text, and nothing else of it.
func TestConfigStoreError_KeepsKnownCauses(t *testing.T) {
	for want, cause := range map[string]error{
		"not stored":                              fmt.Errorf("invalid name %q", valueOther),
		"not stored: context canceled":            fmt.Errorf("get %s: %w", valueOther, context.Canceled),
		"not stored: " + fs.ErrPermission.Error(): &fs.PathError{Op: "open", Path: valueOther, Err: fs.ErrPermission},
		"not stored: " + controllersvc.ErrLauncherDeclarationManaged.Error(): fmt.Errorf("failed to store configuration: %w",
			controllersvc.ErrLauncherDeclarationManaged),
	} {
		assert.EqualError(t, configStoreError("not stored", cause), want)
	}
	assert.ErrorIs(t, configStoreError("x", errors.Join(errors.New(valueOther), context.DeadlineExceeded)), context.DeadlineExceeded)
}
