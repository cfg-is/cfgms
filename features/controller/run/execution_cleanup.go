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

// ExecutionCleanup is one thing that is removed from stored execution payloads: what
// Remove takes out of those that contain Marker.
type ExecutionCleanup struct {
	Marker string
	Remove func(payload []byte) (cleaned []byte, changed bool, err error)
}

// StartExecutionCleanup runs the cleanups in the background over the payload of every
// stored execution that contains their marker, of every tenant and status: at once, then
// every hour, and 5 minutes after a pass that failed. A changed payload replaces the stored
// one only while that is still the one that was read. stop ends the cleanup and waits for
// it; it may be called more than once, and it does not close store. A nil store, or one
// that is no business.WorkflowExecutionCleanupStore, is left alone.
func StartExecutionCleanup(store business.WorkflowExecutionStore, logger logging.Logger, cleanups ...ExecutionCleanup) (stop func()) {
	return startExecutionCleanup(store, logger, defaultConversionPace, cleanups...)
}

func startExecutionCleanup(
	store business.WorkflowExecutionStore, logger logging.Logger, pace conversionPace, cleanups ...ExecutionCleanup,
) (stop func()) {
	cleanupStore, ok := store.(business.WorkflowExecutionCleanupStore)
	if !ok {
		return func() {}
	}
	logger = loggerOrNoop(logger)
	pass := func(ctx context.Context) error {
		var failures []error
		for _, cleanup := range cleanups {
			failures = append(failures, cleanup.pass(ctx, cleanupStore))
		}
		return errors.Join(failures...)
	}
	return startConversion(pace, pass, nil, func(err error) {
		if err != nil {
			logger.Warn("Workflow execution store: stored executions are not all cleaned yet",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}).stop
}

// pass tries to clean each listed record of store once. One that cannot be cleaned now does
// not hold back the others; the first failure is returned. A page that cannot be listed ends
// the pass, and a record that was saved again meanwhile is left for the next one.
func (c ExecutionCleanup) pass(ctx context.Context, store business.WorkflowExecutionCleanupStore) error {
	failure, err := convertPages(
		func(after business.WorkflowExecutionKey, limit int) ([]business.WorkflowExecutionPayload, error) {
			return store.ListExecutionsContaining(ctx, c.Marker, after, limit)
		},
		func(p business.WorkflowExecutionPayload) business.WorkflowExecutionKey { return p.Key },
		func(p business.WorkflowExecutionPayload) error {
			cleaned, changed, err := c.Remove(p.Payload)
			if err == nil && changed {
				err = store.ReplaceExecutionPayload(ctx, p.Key, p.Payload, cleaned)
			}
			if err != nil {
				return fmt.Errorf("tenant %q, execution %q: %w", p.Key.TenantID, p.Key.ExecutionID, err)
			}
			return nil
		})
	return errors.Join(failure, err)
}
