// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"errors"
	"maps"
	"slices"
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
	maxRunConfigIDLen         = 256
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
		ConfigID:      boundedRunText(event.Details["config_id"], maxRunConfigIDLen),
	}
	unapplied := unappliedList{seen: make(map[business.StewardResourceNotApplied]bool)}
	unapplied.addResources(event.Details["apply_outcomes"])
	unapplied.addModules(event.Details["modules"])
	if len(unapplied.entries) == 0 && run.Incomplete() {
		// The run failed and its report names no resource and no module.
		unapplied.addRun(event.Details["message"])
	}
	run.NotApplied, run.NotAppliedOmitted = unapplied.entries, unapplied.omitted
	return run, true
}

// unappliedList collects what a run did not apply, up to maxRunResourcesNotApplied
// entries, and counts the rest.
type unappliedList struct {
	entries []business.StewardResourceNotApplied
	omitted int
	// seen holds the resource and module of every entry, also of the omitted ones.
	seen map[business.StewardResourceNotApplied]bool
}

func (l *unappliedList) add(entry business.StewardResourceNotApplied) {
	key := business.StewardResourceNotApplied{Resource: entry.Resource, Module: entry.Module}
	if l.seen[key] {
		return
	}
	l.seen[key] = true
	if len(l.entries) == maxRunResourcesNotApplied {
		l.omitted++
		return
	}
	l.entries = append(l.entries, entry)
}

// addResources adds each resource with a failed or retry_exhausted outcome.
func (l *unappliedList) addResources(raw interface{}) {
	outcomes, _ := raw.([]interface{})
	for _, o := range outcomes {
		rec, _ := o.(map[string]interface{})
		if status, _ := rec["status"].(string); status != "failed" && status != "retry_exhausted" {
			continue
		}
		l.add(business.StewardResourceNotApplied{
			Resource: boundedRunText(rec["resource_id"], maxRunResourceLen),
			Module:   boundedRunText(rec["module_name"], maxRunModuleLen),
			Reason:   boundedRunText(rec["error"], maxRunReasonLen),
		})
	}
}

// addModules adds each module with the status ERROR that no resource added so far
// uses, in the order of the names: a required module that could not be installed.
// Call it after addResources. A module that could not be installed has the name of
// its bundle, and one that resources use has the name they give: "bundle" or
// "bundle.function".
func (l *unappliedList) addModules(raw interface{}) {
	used := make(map[string]bool, len(l.seen))
	for key := range l.seen {
		used[moduleBundle(key.Module)] = true
	}
	modules, _ := raw.(map[string]interface{})
	for _, name := range slices.Sorted(maps.Keys(modules)) {
		module, _ := modules[name].(map[string]interface{})
		bounded := boundedRunText(name, maxRunModuleLen)
		if status, _ := module["status"].(string); status != "ERROR" || used[moduleBundle(bounded)] {
			continue
		}
		l.add(business.StewardResourceNotApplied{Module: bounded, Reason: boundedRunText(module["message"], maxRunReasonLen)})
	}
}

// moduleBundle returns the bundle of the module reference "bundle" or "bundle.function".
func moduleBundle(module string) string {
	bundle, _, _ := strings.Cut(module, ".")
	return bundle
}

// addRun adds the message of the run itself, when it has one.
func (l *unappliedList) addRun(message interface{}) {
	if reason := boundedRunText(message, maxRunReasonLen); reason != "" {
		l.add(business.StewardResourceNotApplied{Reason: reason})
	}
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
