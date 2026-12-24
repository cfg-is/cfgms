// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"errors"
	"fmt"

	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// executionCleanup removes from stored execution payloads what remove takes out of those
// that contain marker.
type executionCleanup struct {
	store  business.WorkflowExecutionCleanupStore
	marker string
	remove func([]byte) ([]byte, bool, error)
}

// StartExecutionCleanup runs remove in the background over the payload of every stored
// execution that contains marker, of every tenant and status: at once, then every hour,
// and 5 minutes after a pass that failed. A changed payload replaces the stored one only
// while that is still the one that was read. stop ends the cleanup and waits for it; it
// may be called more than once, and it does not close store. A nil store, or one that is
// no business.WorkflowExecutionCleanupStore, is left alone.
func StartExecutionCleanup(
	store business.WorkflowExecutionStore, marker string, remove func([]byte) ([]byte, bool, error), logger logging.Logger,
) (stop func()) {
	return startExecutionCleanup(store, marker, remove, logger, defaultConversionPace)
}

func startExecutionCleanup(
	store business.WorkflowExecutionStore, marker string, remove func([]byte) ([]byte, bool, error),
	logger logging.Logger, pace conversionPace,
) (stop func()) {
	cleanupStore, ok := store.(business.WorkflowExecutionCleanupStore)
	if !ok {
		return func() {}
	}
	logger = loggerOrNoop(logger)
	c := &executionCleanup{store: cleanupStore, marker: marker, remove: remove}
	return startConversion(pace, c.pass, nil, func(err error) {
		if err != nil {
			logger.Warn("Workflow execution store: stored executions are not all cleaned yet",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}).stop
}

// pass tries to clean each listed record once. One that cannot be cleaned now does not hold
// back the others; the first failure is returned. A page that cannot be listed ends the
// pass, and a record that was saved again meanwhile is left for the next one.
func (c *executionCleanup) pass(ctx context.Context) error {
	failure, err := convertPages(
		func(after business.WorkflowExecutionKey, limit int) ([]business.WorkflowExecutionPayload, error) {
			return c.store.ListExecutionsContaining(ctx, c.marker, after, limit)
		},
		func(p business.WorkflowExecutionPayload) business.WorkflowExecutionKey { return p.Key },
		func(p business.WorkflowExecutionPayload) error {
			cleaned, changed, err := c.remove(p.Payload)
			if err == nil && changed {
				err = c.store.ReplaceExecutionPayload(ctx, p.Key, p.Payload, cleaned)
			}
			if err != nil {
				return fmt.Errorf("tenant %q, execution %q: %w", p.Key.TenantID, p.Key.ExecutionID, err)
			}
			return nil
		})
	return errors.Join(failure, err)
}
