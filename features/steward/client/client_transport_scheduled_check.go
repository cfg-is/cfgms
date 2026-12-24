// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// The question a scheduled convergence run asks the controller: is the
// configuration it would serve this steward the one the steward holds?
package client

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	dataplaneInterfaces "github.com/cfgis/cfgms/pkg/dataplane/interfaces"
	"github.com/cfgis/cfgms/pkg/logging"
)

// defaultScheduledPullBound limits the whole pull of a scheduled run. The data
// plane bounds each wait for the controller; this one also ends a transfer that
// never pauses long enough to trip those, since the run's apply waits for it.
const defaultScheduledPullBound = 60 * time.Second

// scheduledPullID is the command ID a scheduled run's pull is logged with.
const scheduledPullID = "scheduled-convergence"

// Log messages of a scheduled run's pull.
const (
	logScheduledPullNoConfig  = "No configuration in force; asking the controller for one"
	logScheduledPullUnchanged = "The controller has no newer configuration"
	logScheduledPullFailed    = "The check for a newer configuration failed; the run goes on with what is in force"
)

// pullScheduledConfig is the first step of a scheduled run. It asks the
// controller for the configuration when it differs from the one in force, or for
// any when none is in force, and applies what it gets. It reports whether the run
// ends here: a configuration was applied, the controller removed the one in
// force, or this steward must not converge. Otherwise the run goes on with the
// configuration in force: it is unchanged, or the check failed.
func (c *TransportClient) pullScheduledConfig(ctx context.Context) (ended bool, err error) {
	contentID, seq, ask := c.scheduledPullQuestion()
	if !ask {
		return false, nil
	}

	pullCtx, cancel := context.WithTimeout(ctx, c.scheduledPullBound)
	defer cancel()
	transfer, err := c.GetConfiguration(pullCtx, contentID)
	switch {
	case c.reportOnly.Load():
		// The refusal of this pull, or a lock that arrived during it.
		return true, nil
	case errors.Is(err, dataplaneInterfaces.ErrConfigUnchanged):
		c.logger.Info(logScheduledPullUnchanged)
		return false, nil
	case status.Code(err) == codes.NotFound:
		return true, c.handleConfigRetrievalError(scheduledPullID, seq, err)
	case err != nil:
		c.logger.Warn(logScheduledPullFailed, "error", logging.SanitizeLogValue(err.Error()))
		return false, nil
	}

	goConfig, err := c.decodeVerifiedConfig(scheduledPullID, transfer.Version, transfer.Data)
	if err != nil {
		c.logger.Warn(logScheduledPullFailed, "error", logging.SanitizeLogValue(err.Error()))
		return false, nil
	}
	return true, c.applyPulledConfig(scheduledPullID, seq, transfer, goConfig)
}

// scheduledPullQuestion decides whether a scheduled run asks the controller. It
// returns the identifier of the configuration in force, empty when there is none,
// and the number of the config fetch, taken while no other one can be applied: the
// result is then stale exactly when a later fetch replaced that configuration.
// It does not ask without a connection, nor for a configuration in force that
// came without an identifier: the answer would always be the whole configuration.
func (c *TransportClient) scheduledPullQuestion() (contentID string, seq uint64, ask bool) {
	if session := c.currentDataPlaneSession(); session == nil || session.IsClosed() || !c.ControlStreamConnected() {
		return "", 0, false
	}
	// An application in progress decides which configuration is in force.
	if c.lockConfigApply() != nil {
		return "", 0, false
	}
	defer c.configApplyMu.Unlock()

	c.lastConfigMu.RLock()
	defer c.lastConfigMu.RUnlock()
	if len(c.lastConfigYAML) == 0 {
		c.logger.Info(logScheduledPullNoConfig)
		return "", c.configFetchSeq.Add(1), true
	}
	if c.lastConfigContentID == "" {
		return "", 0, false
	}
	return c.lastConfigContentID, c.configFetchSeq.Add(1), true
}
