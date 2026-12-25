// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"errors"

	"github.com/cfgis/cfgms/pkg/logging"
	loginterfaces "github.com/cfgis/cfgms/pkg/logging/interfaces"
)

// StartLogCleanup makes edit to the entries that the controller has stored in its log, in
// each of editors: at once, then every hour, and 5 minutes after a pass that failed. A
// later pass finds what another node wrote meanwhile. The first pass, and each later one
// that changed an entry, is logged and given to observe, which may be nil, with the number
// of entries that it changed and whether it finished. stop ends the cleanup and waits for
// it; it may be called more than once.
func StartLogCleanup(
	edit loginterfaces.StoredEntryEdit, logger logging.Logger, observe func(changed int, finished bool),
	editors ...loginterfaces.StoredEntryEditor,
) (stop func()) {
	return startLogCleanup(edit, logger, defaultConversionPace, observe, editors...)
}

func startLogCleanup(
	edit loginterfaces.StoredEntryEdit, logger logging.Logger, pace conversionPace, observe func(changed int, finished bool),
	editors ...loginterfaces.StoredEntryEditor,
) (stop func()) {
	if len(editors) == 0 {
		return func() {}
	}
	logger = loggerOrNoop(logger)
	passes := make([]func(context.Context) (int, error), len(editors))
	for i, editor := range editors {
		passes[i] = editor.EditStored(edit)
	}
	first := true
	return startConversion(pace, func(ctx context.Context) error {
		changed, err := editAll(ctx, passes)
		if changed > 0 || (first && ctx.Err() == nil) {
			first = false
			logger.Info("Log cleanup: pass over the stored log entries", "entries_changed", changed, "finished", err == nil)
			if observe != nil {
				observe(changed, err == nil)
			}
		}
		return err
	}, nil, func(err error) {
		if err != nil {
			logger.Warn("Log cleanup: the stored log entries are not all cleaned yet",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}).stop
}

// editAll makes each pass once. One that fails does not hold back the others.
func editAll(ctx context.Context, passes []func(context.Context) (int, error)) (changed int, err error) {
	var failures []error
	for _, pass := range passes {
		n, err := pass(ctx)
		changed += n
		failures = append(failures, err)
	}
	return changed, errors.Join(failures...)
}
