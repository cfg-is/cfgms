// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Bounds on what one run report may add to a steward record; every value comes
// from a steward that may be compromised. Lengths are in bytes.
const (
	maxRunResourcesNotApplied = 100
	maxRunResourceLen         = 256
	maxRunModuleLen           = 128
	maxRunReasonLen           = 512
	maxRunConfigVersionLen    = 128
	maxRunStatusLen           = 32
)

// RecordStewardRun keeps the result of the configuration run a config_applied
// event reports on the durable record of the reporting steward. event.StewardID
// is the authenticated identity of that steward. A report without a status is
// ignored, a failure is logged and never fails the event, and a nil store is a
// no-op.
func RecordStewardRun(ctx context.Context, store business.StewardStore, logger logging.Logger, event *controlplaneTypes.Event) {
	if store == nil || event == nil {
		return
	}
	run, ok := stewardRunResult(event, time.Now().UTC())
	if !ok {
		return
	}
	applied, err := store.RecordRun(ctx, event.StewardID, run)
	switch {
	case errors.Is(err, business.ErrStewardNotFound):
		logger.Warn("Run report from a steward without a record",
			"steward_id", logging.SanitizeLogValue(event.StewardID))
	case err != nil:
		logger.Error("Failed to record the result of a configuration run",
			"steward_id", logging.SanitizeLogValue(event.StewardID),
			"error", logging.SanitizeLogValue(err.Error()))
	case !applied:
		logger.Debug("Ignored a run report older than the stored one",
			"steward_id", logging.SanitizeLogValue(event.StewardID))
	}
}

// stewardRunResult builds the bounded result of event, received at now; ok is
// false for an event without a run status.
func stewardRunResult(event *controlplaneTypes.Event, now time.Time) (business.StewardRunResult, bool) {
	status := boundedRunText(event.Details["status"], maxRunStatusLen)
	if status == "" {
		return business.StewardRunResult{}, false
	}
	// The steward's own time is kept, also when its clock runs ahead: it only has to
	// order the reports of this steward (business.StewardRunSupersedes).
	reported := event.Timestamp.UTC()
	if event.Timestamp.IsZero() {
		reported = now
	}
	run := business.StewardRunResult{
		ReportedAt:    reported,
		ReceivedAt:    now,
		ConfigVersion: boundedRunText(event.Details["config_version"], maxRunConfigVersionLen),
		Status:        status,
	}
	run.NotApplied, run.NotAppliedOmitted = resourcesNotApplied(event.Details["apply_outcomes"])
	return run, true
}

// resourcesNotApplied lists each resource and module pair that has a failed or
// retry_exhausted outcome, and counts the pairs left out of the list.
func resourcesNotApplied(raw interface{}) (list []business.StewardResourceNotApplied, omitted int) {
	outcomes, _ := raw.([]interface{})
	seen := make(map[[2]string]bool)
	for _, o := range outcomes {
		rec, _ := o.(map[string]interface{})
		if status, _ := rec["status"].(string); status != "failed" && status != "retry_exhausted" {
			continue
		}
		entry := business.StewardResourceNotApplied{
			Resource: boundedRunText(rec["resource_id"], maxRunResourceLen),
			Module:   boundedRunText(rec["module_name"], maxRunModuleLen),
			Reason:   boundedRunText(rec["error"], maxRunReasonLen),
		}
		key := [2]string{entry.Resource, entry.Module}
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(list) == maxRunResourcesNotApplied {
			omitted++
			continue
		}
		list = append(list, entry)
	}
	return list, omitted
}

// boundedRunText returns v, when it is a string, as valid UTF-8 without control
// characters or characters that reorder or break the text around it, and at most
// max bytes long.
func boundedRunText(v interface{}, max int) string {
	s, _ := v.(string)
	s = strings.ToValidUTF8(s, "?")
	if len(s) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Bidi_Control, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, logging.SanitizeLogValue(s))
}
