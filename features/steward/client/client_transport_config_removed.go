// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// A config sync that finds no configuration assigned to the steward, and the
// serialization of config applications.
package client

import (
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/cfgis/cfgms/pkg/logging"
)

// defaultConvergeInterval is the interval of the scheduled convergence loop of
// a steward that has no controller-delivered converge_interval.
const defaultConvergeInterval = 30 * time.Minute

// Log messages of a config sync answered with codes.NotFound: Info for a
// steward that had no configuration in force, Warn for the removal of the one
// that was in force.
const (
	logNoConfigurationAssigned = "No configuration assigned to this steward yet"
	logConfigurationRemoved    = "Configuration removed by the controller; the last applied configuration is no longer enforced"
)

// logStaleConfigFetch is the Debug message of a config fetch whose result is
// discarded because the result of a later fetch was applied first.
const logStaleConfigFetch = "Config sync result discarded: the result of a later config sync was applied first"

// Debug messages of a config application that is skipped because the client
// stops or became report-only.
const (
	logConfigApplyStopping   = "Config application skipped: the client is stopping"
	logConfigApplyReportOnly = "Config application skipped: the client is report-only"
)

// logConfigChangedDuringRun is the Debug message of a steward version or
// launcher step skipped because the config it belongs to is no longer in force.
const logConfigChangedDuringRun = "The config in force changed; the remaining convergence steps of the previous one are skipped"

// errConfigApplyStopping is the error of a config sync or removal whose result was not
// applied because the client stops: the steward must not report the command that asked for
// it completed. The controller sends it again when the steward connects.
var errConfigApplyStopping = errors.New("configuration not applied: the client is stopping")

// errConfigApplyReportOnly is errConfigApplyStopping for a client that became report-only.
var errConfigApplyReportOnly = errors.New("configuration not applied: the client is report-only")

// logConfigSyncFailure logs err, the failure of a config sync no command waits for, with
// log. A client that stops or became report-only is not a failure and is logged at Debug
// level.
func (c *TransportClient) logConfigSyncFailure(log func(msg string, keysAndValues ...interface{}), msg string, err error) {
	if errors.Is(err, errConfigApplyStopping) || errors.Is(err, errConfigApplyReportOnly) {
		log = c.logger.Debug
	}
	log(msg, "error", logging.SanitizeLogValue(err.Error()))
}

// lockConfigApply takes configApplyMu, or returns why the application must not
// run. It does not take a context: a config application waits for the one in
// progress however long it runs, as the apply itself runs without the
// command's deadline. An application that gets the lock after the client
// started stopping (Disconnect closed convergenceStop, or the steward's run
// context ended), or after it became report-only, is skipped: lockConfigApply
// then releases the lock and returns errConfigApplyStopping or
// errConfigApplyReportOnly.
func (c *TransportClient) lockConfigApply() error {
	if !c.configApplyMu.TryLock() {
		if hook := c.configApplyWaitHook; hook != nil {
			hook()
		}
		c.configApplyMu.Lock()
	}
	if c.clientStopping() {
		c.configApplyMu.Unlock()
		c.logger.Debug(logConfigApplyStopping)
		return errConfigApplyStopping
	}
	if c.reportOnly.Load() {
		c.configApplyMu.Unlock()
		c.logger.Debug(logConfigApplyReportOnly)
		return errConfigApplyReportOnly
	}
	return nil
}

// clientStopping reports whether Disconnect closed convergenceStop or the
// steward's run context ended.
func (c *TransportClient) clientStopping() bool {
	c.mu.RLock()
	stop, runCtx := c.convergenceStop, c.shutdownCtx
	c.mu.RUnlock()
	if runCtx != nil && runCtx.Err() != nil {
		return true
	}
	if stop == nil {
		return false
	}
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

// configStillCurrent reports whether gen is still the generation of the
// config in force: no config was applied or removed since, and the client did
// not become report-only, which enforces none. A step that is skipped because
// it is not is logged at Debug level.
func (c *TransportClient) configStillCurrent(gen uint64) bool {
	if c.reportOnly.Load() {
		return false
	}
	if c.configGen.Load() == gen {
		return true
	}
	c.logger.Debug(logConfigChangedDuringRun)
	return false
}

// staleConfigFetch reports whether the result of fetch seq is stale: a fetch
// that started after it had its result applied first. A stale result is
// logged at Debug level; otherwise seq becomes the last applied fetch. The
// caller holds configApplyMu.
func (c *TransportClient) staleConfigFetch(seq uint64, commandID, version string) bool {
	if seq < c.configAppliedSeq {
		c.logger.Debug(logStaleConfigFetch,
			"command_id", logging.SanitizeLogValue(commandID),
			"version", logging.SanitizeLogValue(version))
		return true
	}
	c.configAppliedSeq = seq
	return false
}

// handleConfigRetrievalError handles a failed GetConfiguration of config
// fetch seq.
//
// The controller answers codes.NotFound only for a known steward that has no
// configuration at any level (features/controller/transport configStatusCode):
// none was assigned yet, or the last document was deleted or the last
// declaration halted. That is a normal state, not a fault: the steward drops
// the configuration it had in force (dropAppliedConfiguration) and the sync
// succeeds. Every other failure (an unknown steward, a cross-tenant refusal, a
// controller fault, a transport error, a missing session, a signature failure)
// keeps the configuration in force and fails the sync. So does a client that stops
// or becomes report-only before it can drop the configuration (lockConfigApply).
func (c *TransportClient) handleConfigRetrievalError(commandID string, seq uint64, err error) error {
	if status.Code(err) != codes.NotFound {
		c.logger.Error("Failed to retrieve configuration",
			"command_id", logging.SanitizeLogValue(commandID),
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("config retrieval failed: %w", err)
	}
	// The removal is accepted: no launcher declaration is in force for a
	// placement's re-check from now on, before the wait for configApplyMu
	// (ordered by fetch, a newer fetch's declaration wins).
	c.launcherConverge.observeFetched(seq, "", false)
	if err := c.lockConfigApply(); err != nil {
		return err
	}
	defer c.configApplyMu.Unlock()
	if c.staleConfigFetch(seq, commandID, "") {
		return nil
	}
	if c.dropAppliedConfiguration() {
		c.logger.Warn(logConfigurationRemoved, "command_id", logging.SanitizeLogValue(commandID))
		return nil
	}
	c.logger.Info(logNoConfigurationAssigned, "command_id", logging.SanitizeLogValue(commandID))
	return nil
}

// dropAppliedConfiguration puts the steward in the in-force state of one that
// never received a controller config and reports whether a config was in force:
//
//   - the last applied config is cleared, so no convergence tick applies it
//     again and its desired steward version is no longer converged; a tick
//     pulls the configuration instead (pullScheduledConfig);
//   - no launcher declaration is in force (handleConfigRetrievalError observed
//     the empty declaration when it accepted the removal), so a placement
//     waiting for the steward to settle, or one whose download is in
//     progress, does not act and the heartbeat reports the placement state
//     "none";
//   - the convergence interval and the steward binary downgrade authorization
//     return to the values the steward started with (the default interval and
//     the steward.cfg allow_downgrade);
//   - the executor stops the monitors the config started and drops the module
//     DNA of its resources, its drift modes and its module installer
//     (execution.Executor.ForgetConfiguration).
//
// Nothing already applied on the host is reverted. The caller holds
// configApplyMu, so no config apply or convergence tick's apply runs
// meanwhile; a tick's steward version or launcher step that runs after its
// apply is skipped (configGen).
func (c *TransportClient) dropAppliedConfiguration() bool {
	c.lastConfigMu.Lock()
	hadConfig := len(c.lastConfigYAML) != 0
	c.lastConfigYAML, c.lastConfigVersion, c.lastConfigContentID = nil, "", ""
	c.lastConfigMu.Unlock()
	c.configGen.Add(1)

	c.setConvergeInterval(defaultConvergeInterval)
	c.mu.Lock()
	c.upgradeAllowDowngrade = c.localUpgradeAllowDowngrade
	executor := c.configExecutor
	c.mu.Unlock()
	if executor != nil {
		executor.ForgetConfiguration()
	}
	return hadConfig
}
