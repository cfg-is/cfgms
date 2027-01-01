// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package nodes

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/workflow"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// The steps that change a steward's configuration read the names of the steward, the
// machine and the cluster from run variables. An error of such a step names the variable
// and never its value, and it has no text of a wrapped error of a store, which can quote
// the name that was asked for.

// configStepError returns err as the error of the step named stepName. The start of its
// text has none of business.StoredErrorValueMarkers.
func configStepError(kind workflow.StepType, stepName string, err error) error {
	return fmt.Errorf("%s in step %q: %w", kind, stepName, err)
}

// knownStoreErrors are the causes that an error keeps: each has a fixed text.
var knownStoreErrors = []error{
	context.Canceled, context.DeadlineExceeded, fs.ErrPermission, syscall.ENOSPC,
	cfgconfig.ErrAtomicRetryExhausted, service.ErrLauncherDeclarationManaged, service.ErrDomainOwnedByOtherTenant,
}

// configStoreError is the error of a read or a write of a stored config that failed with
// cause. The text says what failed. Of cause it keeps one of knownStoreErrors, or the
// codes of a config that is not valid.
func configStoreError(what string, cause error) error {
	for _, known := range knownStoreErrors {
		if errors.Is(cause, known) {
			return fmt.Errorf("%s: %w", what, known)
		}
	}
	var refused *service.ValidationFailedError
	if !errors.As(cause, &refused) {
		return errors.New(what)
	}
	codes := make([]string, len(refused.Errors))
	for i, e := range refused.Errors {
		codes[i] = e.Field + " " + e.Code
	}
	return fmt.Errorf("%s: the configuration is not valid (%s)", what, strings.Join(codes, ", "))
}

// configStepInputs are the run variables that both steps need, and the tenant of the run.
type configStepInputs struct {
	tenantID, stewardID, vmName, clusterName string
}

func readConfigStepInputs(execution *workflow.WorkflowExecution) (in configStepInputs, err error) {
	if in.stewardID, err = requireStringVar(execution, "steward_id"); err != nil {
		return in, err
	}
	configuredTenantID, _ := optionalStringVar(execution, "tenant_id")
	if in.tenantID, err = requireAuthorizedTenant(execution, configuredTenantID); err != nil {
		return in, err
	}
	if in.vmName, err = requireStringVar(execution, "vm_name"); err != nil {
		return in, err
	}
	in.clusterName, err = requireStringVar(execution, "cluster_name")
	return in, err
}

// readDeviceConfig returns the stored device-scope config of the steward of in.
func readDeviceConfig(ctx context.Context, store cfgconfig.ConfigStore, in configStepInputs) (*stewardtypes.StewardConfig, error) {
	entry, err := store.GetConfig(ctx, &cfgconfig.ConfigKey{TenantID: in.tenantID, Namespace: "stewards", Name: in.stewardID})
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return nil, errors.New("device config not found for the steward that steward_id names")
	}
	if err != nil {
		return nil, configStoreError("the device config of the steward that steward_id names could not be read", err)
	}
	var cfg stewardtypes.StewardConfig
	if yaml.Unmarshal(entry.Data, &cfg) != nil {
		return nil, errors.New("the device config of the steward that steward_id names is not readable YAML")
	}
	return &cfg, nil
}

// storeDeviceConfig stores cfg as the device-scope config of the steward of in, through the
// validated path, and has it delivered.
func storeDeviceConfig(ctx context.Context, configSvc *service.ConfigurationServiceV2, deliver DeliverConfigFunc,
	in configStepInputs, cfg *stewardtypes.StewardConfig) error {
	if err := configSvc.SetConfiguration(ctx, in.tenantID, in.stewardID, cfg); err != nil {
		return configStoreError("the changed device config of the steward that steward_id names could not be stored", err)
	}
	deliverConfig(ctx, deliver, in.tenantID, in.stewardID)
	return nil
}
