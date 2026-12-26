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
	name  string
	vars  map[string]interface{}
	shown []string
	fails string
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

// The steps that change a steward's configuration write no value of a run variable to the
// log or to the stored execution. The one exception is the name of a steward whose stored
// config the step found: the services name it when they store and deliver the config.
func TestConfigSteps_LogAndStoreNoRunValue(t *testing.T) {
	for kind, cases := range map[workflow.StepType][]valueStepCase{
		workflow.StepTypeSetHARole:             setHARoleCases(),
		workflow.StepTypeMoveResourceToCluster: moveResourceCases(),
	} {
		for _, tc := range cases {
			t.Run(string(kind)+"/"+tc.name, func(t *testing.T) {
				logDir := pkgtesting.LogToFile(t)
				sm := pkgtesting.SetupTestStorage(t)
				storeValueConfigs(t, sm)
				logger := logging.ForComponent("controller")
				configSvc := controllersvc.NewConfigurationServiceV2(logger, sm, nil)
				engine := workflow.NewEngine(nil, logger, nil, nil, nil,
					NewSetHARoleNodeExecutor(sm.GetConfigStore(), configSvc, nil),
					NewMoveResourceToClusterNodeExecutor(sm.GetConfigStore(), configSvc, nil),
					workflow.WithExecutionStore(sm.GetWorkflowExecutionStore()),
					workflow.WithContentPermissionLookup(func(context.Context, string, string, string, string) (bool, []string, error) {
						return true, workflow.StepPermissionIDs(), nil
					}))
				t.Cleanup(engine.Shutdown)

				wf := workflow.Workflow{Name: "values", Steps: []workflow.Step{{Name: "checked", Type: kind}}}
				ctx := workflow.WithPermissionListOf(tenantCtx(), &workflow.VersionedWorkflow{Workflow: wf}, rsRunTenant)
				exec, err := engine.ExecuteWorkflow(ctx, wf, tc.vars)
				require.NoError(t, err)
				waitExecution(t, exec)
				assertRunShowsNoValue(t, sm, exec, logDir, tc)
			})
		}
	}
}

// The script step of a script run takes its targets and parameter values from the run
// inputs. A device that the targets name is shown once it is found in the run tenant.
func TestRunStep_LogsAndStoresNoRunValue(t *testing.T) {
	inputs := func(targets string) map[string]interface{} {
		return map[string]interface{}{"targets": targets, "param_zone": valueZone}
	}
	for _, tc := range []valueStepCase{
		{name: "ok", vars: inputs("id:" + paramDeviceA)},
		{name: "device that is not here", vars: inputs("id:" + paramDeviceA + "," + valueOther), fails: "2 of 2"},
		{name: "device of another tenant", vars: inputs("id:" + paramDeviceA + "," + otherTenantDevice), fails: "2 of 2"},
		{name: "nothing matches", vars: inputs("id:" + valueOther), fails: "matched no device"},
		{name: "path", vars: inputs(valuePath), fails: "targets"},
		{name: "text before a colon", vars: inputs(valueOther + ":x"), fails: "not a device selector"},
		{name: "text after a term", vars: inputs("os:linux " + valueOther + ":x"), fails: "not a device selector"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logDir := pkgtesting.LogToFile(t)
			f := newRunStepFixture(t, true)
			sm := pkgtesting.SetupTestStorage(t)
			f.engine = workflow.NewEngine(nil, logging.ForComponent("controller"), nil, nil, nil, nil, nil,
				workflow.WithExecutionStore(sm.GetWorkflowExecutionStore()),
				workflow.WithScriptStepExecutor(f.executor), workflow.WithPublicationVerifier(f.publisher.verifier()),
				workflow.WithScriptRunVerifier(f.scriptRunVerifier))
			t.Cleanup(f.engine.Shutdown)
			exec, err := f.start(f.publishedRunWorkflow(t), tc.vars)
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
