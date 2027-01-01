// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package nodes

import (
	"context"
	"slices"
	"strings"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
)

// outputUndecidedDevices is the output key of a script step or a ring health step that
// lists the devices it left out because their stored DNA, or the tags that decide the
// selector, could not be read.
const outputUndecidedDevices = "undecided_devices"

// maxLoggedUndecidedDevices is the most device IDs the warning names.
const maxLoggedUndecidedDevices = 5

// undecidedCollectorKey carries, in the context of one Execute, the IDs of the devices
// its fleet queries could not decide.
type undecidedCollectorKey struct{}

// undecidedDeviceIDs returns the IDs of the reachable stewards of undecided, sorted.
func undecidedDeviceIDs(undecided []fleet.StewardResult) []string {
	var ids []string
	for _, st := range fleet.OnlyReachable(undecided) {
		ids = append(ids, st.ID)
	}
	slices.Sort(ids)
	return ids
}

// warnUndecidedDevices logs one warning that names the count and the first few IDs of the
// devices left out of the targets of node. It does nothing when there are none.
func warnUndecidedDevices(node string, ids []string) {
	if len(ids) == 0 {
		return
	}
	scriptNodeLogger.Warn("devices left out of the targets: their stored DNA or their tags cannot be read",
		"node", logging.SanitizeLogValue(node),
		"count", len(ids),
		"device_ids", logging.SanitizeLogValue(strings.Join(ids[:min(len(ids), maxLoggedUndecidedDevices)], ",")))
}

// reportUndecidedDevices warns about the undecided stewards of a script step's fleet query
// and records their IDs for the step's output. What the step runs on is not changed.
func reportUndecidedDevices(ctx context.Context, node string, undecided []fleet.StewardResult) {
	ids := undecidedDeviceIDs(undecided)
	warnUndecidedDevices(node, ids)
	if collected, ok := ctx.Value(undecidedCollectorKey{}).(*[]string); ok && len(ids) > 0 {
		*collected = ids
	}
}

// withUndecidedDevices adds the IDs of the devices a step left out to its output.
func withUndecidedDevices(result workflow.StepResult, ids []string) workflow.StepResult {
	if len(ids) > 0 {
		result.Output[outputUndecidedDevices] = ids
	}
	return result
}
