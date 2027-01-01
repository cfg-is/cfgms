// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package nodes

import (
	"context"
	"errors"
	"reflect"
	"time"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/workflow"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	"gopkg.in/yaml.v3"
)

// MoveResourceToClusterNodeExecutor implements workflow.MoveResourceToClusterStepExecutor.
// It atomically relocates a named hyperv.vm resource from a steward's device-scope config
// (stewards/<stewardID>) to the tenant's cluster-scope config (cluster-policies/<clusterName>),
// preserving Config unchanged.
//
// Write order: cluster-add (raw ConfigStore) before device-remove (ConfigurationServiceV2).
// A crash between the two writes leaves the resource in both docs; re-running the step
// detects this and completes the device-side removal without re-writing the cluster doc.
type MoveResourceToClusterNodeExecutor struct {
	store     cfgconfig.ConfigStore
	configSvc *service.ConfigurationServiceV2
	deliver   DeliverConfigFunc
}

// NewMoveResourceToClusterNodeExecutor constructs a MoveResourceToClusterNodeExecutor.
// store handles all reads and the cluster-policies write (no service-layer equivalent for
// that namespace). configSvc handles the device-scope write via its validated + fan-out path.
// deliver is called after each successful device-scope write; nil leaves the delivery to the
// fan-out alone, which a steward that is not connected misses.
func NewMoveResourceToClusterNodeExecutor(store cfgconfig.ConfigStore, configSvc *service.ConfigurationServiceV2, deliver DeliverConfigFunc) *MoveResourceToClusterNodeExecutor {
	return &MoveResourceToClusterNodeExecutor{
		store:     store,
		configSvc: configSvc,
		deliver:   deliver,
	}
}

// ExecuteMoveResourceToClusterStep satisfies workflow.MoveResourceToClusterStepExecutor.
// Required variables in execution.Variables: steward_id, tenant_id, vm_name, cluster_name.
func (e *MoveResourceToClusterNodeExecutor) ExecuteMoveResourceToClusterStep(ctx context.Context, step workflow.Step, execution *workflow.WorkflowExecution) (workflow.StepResult, error) {
	startTime := time.Now()
	if err := e.moveResource(ctx, execution); err != nil {
		err = configStepError(workflow.StepTypeMoveResourceToCluster, step.Name, err)
		return failedMoveResult(startTime, err), err
	}
	return completedMoveResult(startTime), nil
}

func (e *MoveResourceToClusterNodeExecutor) moveResource(ctx context.Context, execution *workflow.WorkflowExecution) error {
	in, err := readConfigStepInputs(execution)
	if err != nil {
		return err
	}
	clusterKey := &cfgconfig.ConfigKey{TenantID: in.tenantID, Namespace: "cluster-policies", Name: in.clusterName}
	clusterCfg, err := e.readClusterConfig(ctx, clusterKey)
	if err != nil {
		return err
	}
	deviceCfg, err := readDeviceConfig(ctx, e.store, in)
	if err != nil {
		return err
	}
	deviceIdx := findHypervVMResource(deviceCfg.Resources, in.vmName)
	clusterIdx := findHypervVMResource(clusterCfg.Resources, in.vmName)

	switch {
	case deviceIdx < 0 && clusterIdx < 0:
		return errors.New("the hyperv.vm resource that vm_name names was not found in the device config or the cluster config; nothing to migrate")
	case deviceIdx < 0:
		return nil // Fully migrated: absent from the device, present in the cluster.
	case clusterIdx < 0:
		// Normal first run: write the resource to the cluster doc FIRST.
		upsertResourceByName(clusterCfg, deviceCfg.Resources[deviceIdx])
		if err := e.storeClusterConfig(ctx, clusterKey, clusterCfg); err != nil {
			return err
		}
	case !reflect.DeepEqual(deviceCfg.Resources[deviceIdx].Config, clusterCfg.Resources[clusterIdx].Config):
		// No writes.
		return errors.New("conflicting definitions of the resource that vm_name names in the device config and the cluster config; manual reconciliation required")
	}
	// Here the cluster doc has the resource, from this run or from one that stopped before
	// this point (identical Config). Remove it from the device doc SECOND.
	deviceCfg.Resources = append(deviceCfg.Resources[:deviceIdx], deviceCfg.Resources[deviceIdx+1:]...)
	return storeDeviceConfig(ctx, e.configSvc, e.deliver, in, deviceCfg)
}

// readClusterConfig returns the cluster doc under key. A missing one is not an error: it is
// an empty config.
func (e *MoveResourceToClusterNodeExecutor) readClusterConfig(ctx context.Context, key *cfgconfig.ConfigKey) (*stewardtypes.StewardConfig, error) {
	var cfg stewardtypes.StewardConfig
	entry, err := e.store.GetConfig(ctx, key)
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return &cfg, nil
	}
	if err != nil {
		return nil, configStoreError("the cluster config that cluster_name names could not be read", err)
	}
	if yaml.Unmarshal(entry.Data, &cfg) != nil {
		return nil, errors.New("the cluster config that cluster_name names is not readable YAML")
	}
	return &cfg, nil
}

func (e *MoveResourceToClusterNodeExecutor) storeClusterConfig(ctx context.Context, key *cfgconfig.ConfigKey, cfg *stewardtypes.StewardConfig) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return errors.New("the changed cluster config could not be written as YAML")
	}
	err = e.store.StoreConfig(ctx, &cfgconfig.ConfigEntry{Key: key, Data: data, Format: cfgconfig.ConfigFormatYAML})
	if err != nil {
		return configStoreError("the cluster config that cluster_name names could not be stored", err)
	}
	return nil
}

// findHypervVMResource returns the index of the first ResourceConfig with the given name
// and Module == "hyperv.vm", or -1 if not found.
func findHypervVMResource(resources []stewardtypes.ResourceConfig, name string) int {
	for i, r := range resources {
		if r.Name == name && r.Module == "hyperv.vm" {
			return i
		}
	}
	return -1
}

// upsertResourceByName adds resource to cfg.Resources, replacing any existing entry with
// the same Name.
func upsertResourceByName(cfg *stewardtypes.StewardConfig, resource stewardtypes.ResourceConfig) {
	for i, r := range cfg.Resources {
		if r.Name == resource.Name {
			cfg.Resources[i] = resource
			return
		}
	}
	cfg.Resources = append(cfg.Resources, resource)
}

func failedMoveResult(startTime time.Time, err error) workflow.StepResult {
	endTime := time.Now()
	return workflow.StepResult{
		Status:    workflow.StatusFailed,
		StartTime: startTime,
		EndTime:   &endTime,
		Duration:  endTime.Sub(startTime),
		Error:     err.Error(),
	}
}

func completedMoveResult(startTime time.Time) workflow.StepResult {
	endTime := time.Now()
	return workflow.StepResult{
		Status:    workflow.StatusCompleted,
		StartTime: startTime,
		EndTime:   &endTime,
		Duration:  endTime.Sub(startTime),
	}
}
