// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package execution_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/discovery"
	"github.com/cfgis/cfgms/features/steward/execution"
	"github.com/cfgis/cfgms/features/steward/factory"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// namedResultModule ends each resource the way the first part of its name says, with the
// errors a module returns in that case: ok, same, fail, timeout, defer, exhausted.
type namedResultModule struct{ converged map[string]bool }

func (m *namedResultModule) Get(_ context.Context, id string) (modules.ConfigState, error) {
	state := "absent"
	if m.converged[id] || strings.HasPrefix(id, "same") {
		state = "present"
	}
	return &mapConfigState{data: map[string]interface{}{"state": state}}, nil
}

func (m *namedResultModule) Set(_ context.Context, id string, _ modules.ConfigState) error {
	kind, _, _ := strings.Cut(id, "-")
	switch kind {
	case "fail":
		return errors.New("disk full")
	case "timeout":
		return context.DeadlineExceeded
	case "defer":
		return modules.NewRebootDeferredError(time.Time{})
	case "exhausted":
		return modules.NewRetryExhaustedError("exit status 1", "creating")
	}
	m.converged[id] = true
	return nil
}

// applyNamed applies one resource per "module/name" reference. The module "watched" runs in
// monitor mode, "managed" corrects drift, and any other name cannot be loaded.
func applyNamed(t *testing.T, ctx context.Context, refs ...string) *cpTypes.ConfigStatusReport {
	t.Helper()
	errCfg := stewardconfig.ErrorHandlingConfig{
		ModuleLoadFailure:  stewardconfig.ActionContinue,
		ResourceFailure:    stewardconfig.ActionWarn,
		ConfigurationError: stewardconfig.ActionFail,
	}
	f := factory.New(discovery.ModuleRegistry{}, errCfg, logging.NewNoopLogger())
	f.RegisterModule("managed", &namedResultModule{converged: map[string]bool{}})
	f.RegisterModule("watched", &namedResultModule{converged: map[string]bool{}})
	ex, err := execution.NewExecutor(&execution.ExecutorConfig{Logger: logging.NewNoopLogger(), Factory: f, ErrorHandling: errCfg})
	require.NoError(t, err)
	ex.SetModuleDriftModes(map[string]stewardconfig.DriftMode{"watched": stewardconfig.DriftModeMonitor})

	resources := make([]map[string]interface{}, 0, len(refs))
	for _, ref := range refs {
		module, name, _ := strings.Cut(ref, "/")
		resources = append(resources, map[string]interface{}{
			"name": name, "module": module, "config": map[string]string{"state": "present"},
		})
	}
	data, err := json.Marshal(map[string]interface{}{"steward": map[string]string{"id": "s"}, "resources": resources})
	require.NoError(t, err)
	report, err := ex.ApplyConfiguration(ctx, data, "v1")
	require.NoError(t, err)
	return report
}

// moduleReport is what a ModuleStatus says, without its timestamp.
type moduleReport struct {
	status, message string
	// success, error, non-compliant, deferred, retry-exhausted, total
	counts [6]int
}

const (
	msgOK           = "Configuration applied successfully"
	msgErrors       = "Configuration applied with errors"
	msgNonCompliant = "Configuration monitored: drift detected but not corrected"
	msgExhausted    = "Configuration applied: bounded auto-retry exhausted for at least one resource, needs an operator"
	msgDeferred     = "Configuration partially deferred: reboot-gated actions outside window"
)

// TestApplyConfiguration_Report covers what each result of a resource does to the status,
// the message and the counts of its module and of the whole configuration.
func TestApplyConfiguration_Report(t *testing.T) {
	cases := []struct {
		name            string
		refs            []string
		status, message string
		modules         map[string]moduleReport
		outcomes        []string
	}{
		{"no resources", nil, "OK", msgOK, map[string]moduleReport{}, nil},
		{"applied and unchanged", []string{"managed/ok-1", "managed/same-1"}, "OK", msgOK,
			map[string]moduleReport{"managed": {"OK", "Applied 2 resources", [6]int{2, 0, 0, 0, 0, 2}}},
			[]string{"applied", "applied"}},
		{"failed and timed out", []string{"managed/fail-1", "managed/ok-1", "managed/timeout-1"}, "ERROR", msgErrors,
			map[string]moduleReport{"managed": {"ERROR", "Applied 1/3 resources (2 errors)", [6]int{1, 2, 0, 0, 0, 3}}},
			[]string{"failed", "applied", "failed"}},
		{"monitored", []string{"watched/same-1", "watched/drift-1"}, "NON_COMPLIANT", msgNonCompliant,
			map[string]moduleReport{"watched": {"NON_COMPLIANT", "Monitored 2 resources (1 non-compliant)", [6]int{1, 0, 1, 0, 0, 2}}},
			[]string{"applied", "partial"}},
		{"deferred", []string{"managed/defer-1", "managed/ok-1"}, "DEFERRED", msgDeferred,
			map[string]moduleReport{"managed": {"DEFERRED", "Deferred 1/2 resources (outside reboot_window)", [6]int{1, 0, 0, 1, 0, 2}}},
			[]string{"partial", "applied"}},
		{"retry exhausted", []string{"managed/exhausted-1", "managed/ok-1"}, "RETRY_EXHAUSTED", msgExhausted,
			map[string]moduleReport{"managed": {"RETRY_EXHAUSTED", "Applied 1/2 resources (1 retry-exhausted)", [6]int{1, 0, 0, 0, 1, 2}}},
			[]string{"retry_exhausted", "applied"}},
		// A module that cannot be loaded under the continue policy fails its resources only.
		{"module not loaded", []string{"unknown/any-1", "managed/ok-1"}, "ERROR", msgErrors,
			map[string]moduleReport{
				"unknown": {"ERROR", "Applied 0/1 resources (1 errors)", [6]int{0, 1, 0, 0, 0, 1}},
				"managed": {"OK", "Applied 1 resources", [6]int{1, 0, 0, 0, 0, 1}},
			},
			[]string{"failed", "applied"}},

		// Among the other statuses the first one stays; the message and the whole
		// configuration follow a fixed order.
		{"deferred before retry exhausted", []string{"managed/defer-1", "managed/exhausted-1"}, "RETRY_EXHAUSTED", msgExhausted,
			map[string]moduleReport{"managed": {"DEFERRED", "Applied 0/2 resources (1 retry-exhausted)", [6]int{0, 0, 0, 1, 1, 2}}},
			[]string{"partial", "retry_exhausted"}},
		{"retry exhausted before deferred", []string{"managed/exhausted-1", "managed/defer-1"}, "RETRY_EXHAUSTED", msgExhausted,
			map[string]moduleReport{"managed": {"RETRY_EXHAUSTED", "Applied 0/2 resources (1 retry-exhausted)", [6]int{0, 0, 0, 1, 1, 2}}},
			[]string{"retry_exhausted", "partial"}},
		{"an error replaces the status", []string{"managed/defer-1", "managed/fail-1"}, "ERROR", msgErrors,
			map[string]moduleReport{"managed": {"ERROR", "Applied 0/2 resources (1 errors)", [6]int{0, 1, 0, 1, 0, 2}}},
			[]string{"partial", "failed"}},
		{"an error stays", []string{"managed/fail-1", "managed/defer-1", "managed/exhausted-1"}, "ERROR", msgErrors,
			map[string]moduleReport{"managed": {"ERROR", "Applied 0/3 resources (1 errors)", [6]int{0, 1, 0, 1, 1, 3}}},
			[]string{"failed", "partial", "retry_exhausted"}},
		{"non-compliant goes before retry exhausted and deferred",
			[]string{"managed/exhausted-1", "managed/defer-1", "watched/drift-1"}, "NON_COMPLIANT", msgNonCompliant,
			map[string]moduleReport{
				"managed": {"RETRY_EXHAUSTED", "Applied 0/2 resources (1 retry-exhausted)", [6]int{0, 0, 0, 1, 1, 2}},
				"watched": {"NON_COMPLIANT", "Monitored 1 resources (1 non-compliant)", [6]int{0, 0, 1, 0, 0, 1}},
			},
			[]string{"retry_exhausted", "partial", "partial"}},
		{"an error goes before non-compliant", []string{"watched/drift-1", "managed/fail-1"}, "ERROR", msgErrors,
			map[string]moduleReport{
				"managed": {"ERROR", "Applied 0/1 resources (1 errors)", [6]int{0, 1, 0, 0, 0, 1}},
				"watched": {"NON_COMPLIANT", "Monitored 1 resources (1 non-compliant)", [6]int{0, 0, 1, 0, 0, 1}},
			},
			[]string{"partial", "failed"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := time.Now()
			report := applyNamed(t, context.Background(), tc.refs...)

			assert.Equal(t, "v1", report.ConfigVersion)
			assert.Equal(t, tc.status, report.Status)
			assert.Equal(t, tc.message, report.Message)

			got := make(map[string]moduleReport)
			for name, m := range report.Modules {
				assert.Equal(t, name, m.Name)
				assert.False(t, m.Timestamp.Before(before))
				r := moduleReport{status: m.Status, message: m.Message}
				for i, key := range []string{"success_count", "error_count", "non_compliant_count", "deferred_count", "retry_exhausted_count", "total_count"} {
					count, ok := m.Details[key].(int)
					assert.True(t, ok, "%s is always there", key)
					r.counts[i] = count
				}
				got[name] = r
			}
			assert.Equal(t, tc.modules, got)

			var outcomes []string
			for i, o := range report.ApplyOutcomes {
				assert.Equal(t, tc.refs[i], o.ModuleName+"/"+o.ResourceID)
				outcomes = append(outcomes, o.Status)
			}
			assert.Equal(t, tc.outcomes, outcomes)
		})
	}
}

// TestApplyConfiguration_ReportErrorTexts: a failure and an exhausted retry are listed apart,
// each with its resource, in the order of the resources.
func TestApplyConfiguration_ReportErrorTexts(t *testing.T) {
	report := applyNamed(t, context.Background(),
		"managed/fail-1", "managed/exhausted-1", "managed/defer-1", "managed/fail-2", "managed/exhausted-2")

	details := report.Modules["managed"].Details
	assert.Equal(t, []string{
		"fail-1: failed to apply configuration: disk full",
		"fail-2: failed to apply configuration: disk full",
	}, details["errors"])
	assert.Equal(t, []string{
		"exhausted-1: retry budget exhausted: last failed from creating: exit status 1",
		"exhausted-2: retry budget exhausted: last failed from creating: exit status 1",
	}, details["retry_exhausted_errors"])
	assert.Equal(t, "reboot deferred: no upcoming window scheduled", report.ApplyOutcomes[2].Error)

	details = applyNamed(t, context.Background(), "managed/ok-1").Modules["managed"].Details
	assert.NotContains(t, details, "errors")
	assert.NotContains(t, details, "retry_exhausted_errors")
}

// TestApplyConfiguration_CancelledIsAnError: a run that was cut off reports an error and
// names each resource that it did not reach.
func TestApplyConfiguration_CancelledIsAnError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	report := applyNamed(t, ctx, "managed/ok-1")
	assert.Equal(t, "ERROR", report.Status)
	assert.Equal(t, msgErrors, report.Message)
	assert.Equal(t, "ERROR", report.Modules["managed"].Status)
	require.Len(t, report.ApplyOutcomes, 1)
	assert.Equal(t, "ok-1", report.ApplyOutcomes[0].ResourceID)
	assert.Equal(t, "failed", report.ApplyOutcomes[0].Status)
	assert.Contains(t, report.ApplyOutcomes[0].Error, "execution cancelled")
	assert.GreaterOrEqual(t, report.ExecutionTimeMs, int64(0))
}
