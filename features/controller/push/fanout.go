// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package push

import (
	"context"

	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/logging"
)

// FanoutResult captures per-steward delivery outcomes from Fanout.
type FanoutResult struct {
	Succeeded []string
	Failed    map[string]error
}

// terminalStewardStatuses are ControllerService steward statuses that mean the
// steward is not reachable for a config push. registered/healthy/active are all
// reachable; only these definitively-dead states are skipped. (Issue #1572)
var terminalStewardStatuses = map[string]struct{}{
	"lost":         {},
	"deregistered": {},
	"quarantined":  {},
	// tampered: no config is pushed to a steward that raised a tamper alarm.
	"tampered": {},
}

// Reachable reports whether a steward in status can be sent a config sync: every
// status but the terminal ones (lost, deregistered, quarantined, tampered).
func Reachable(status string) bool {
	_, terminal := terminalStewardStatuses[status]
	return !terminal
}

// Fanout sends a CommandSyncConfig to every reachable steward via the command
// publisher. Stewards in a terminal status (lost/deregistered/quarantined/tampered) are
// skipped. A failure for one steward does not block delivery to others.
func Fanout(
	ctx context.Context,
	cfg *StewardConfiguration,
	stewards []*service.StewardInfo,
	publisher *commands.Publisher,
	logger logging.Logger,
) FanoutResult {
	return FanoutWithCommandIDs(ctx, cfg, stewards, publisher, nil, logger)
}

// FanoutWithCommandIDs is Fanout, except a steward with an entry in commandIDs
// is sent its command under that ID (its delivery record ID). A steward with no
// entry, or a nil map, gets a generated ID.
func FanoutWithCommandIDs(
	ctx context.Context,
	cfg *StewardConfiguration,
	stewards []*service.StewardInfo,
	publisher *commands.Publisher,
	commandIDs map[string]string,
	logger logging.Logger,
) FanoutResult {
	result := FanoutResult{
		Succeeded: []string{},
		Failed:    make(map[string]error),
	}

	for _, steward := range stewards {
		if !Reachable(steward.Status) {
			continue
		}

		var err error
		if id, ok := commandIDs[steward.ID]; ok {
			err = publisher.TriggerConfigSyncWithID(ctx, id, steward.ID)
		} else {
			_, err = publisher.TriggerConfigSync(ctx, steward.ID)
		}
		if err != nil {
			logger.Error("Failed to trigger config sync for steward",
				"steward_id", logging.SanitizeLogValue(steward.ID),
				"error", err)
			result.Failed[steward.ID] = err
		} else {
			logger.Info("Triggered config sync for steward",
				"steward_id", logging.SanitizeLogValue(steward.ID))
			result.Succeeded = append(result.Succeeded, steward.ID)
		}
	}

	return result
}
