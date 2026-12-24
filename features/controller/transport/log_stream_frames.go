// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package transport

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
)

// What is kept of one frame is bounded: a steward may send any.
const (
	// maxEventMessageBytes bounds the message of an event. A repair sends the
	// local data it is about to delete as events of 32 KiB each, so what is
	// confirmed must be stored whole.
	maxEventMessageBytes = 48 * 1024

	// maxLogMessageBytes bounds the message of a log frame.
	maxLogMessageBytes = 8 * 1024

	// maxFrameFieldBytes bounds the names and values kept from one frame, and
	// maxFieldValueBytes one value.
	maxFrameFieldBytes = 16 * 1024
	maxFieldValueBytes = 8 * 1024

	// maxClockLead is how far ahead of the controller an entry may be dated.
	maxClockLead = 5 * time.Minute

	// minClockOffset is the change of the difference between the clocks that counts.
	// Less may be the time that a frame was on its way.
	minClockOffset = 30 * time.Second

	// maxEpochBytes is more than any epoch has.
	maxEpochBytes = 128

	// reportedTimeField keeps the steward's own time of an entry whose time was
	// corrected or not usable.
	reportedTimeField = "reported_time"

	// fieldsTruncatedField marks an entry whose fields were over the size bound.
	fieldsTruncatedField = "fields_truncated"

	// maxComponentRunes is more than any component name has.
	maxComponentRunes = 255
)

// stewardLogFrameFields are the protocol fields of a frame. They identify and
// classify it, so they are never redacted or left out for size.
var stewardLogFrameFields = []string{
	logging.StewardLogFieldKind,
	logging.StewardLogFieldSource,
	logging.StewardLogFieldEpoch,
	logging.StewardLogFieldSeq,
	logging.StewardLogFieldSent,
	logging.StewardLogFieldLevel,
	logging.StewardLogFieldThrough,
	logging.StewardLogFieldGapFrom,
	logging.StewardLogFieldGapTo,
	logging.StewardLogFieldGapCount,
}

// cleanText makes a short steward-supplied string safe to store: control
// characters are replaced, the length is bounded and the result is valid UTF-8.
func cleanText(s string) string {
	return strings.ToValidUTF8(logging.SanitizeLogValue(s), "")
}

// boundedText is s in valid UTF-8 without control characters other than line
// breaks and tabs, cut to at most limit bytes.
func boundedText(s string, limit int) string {
	const cut = "[truncated]"
	s = strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && unicode.IsControl(r) {
			return '_'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit-len(cut)], "") + cut
}

// redactText removes secrets from the part of s that can be stored.
func redactText(s string, limit int) string {
	return boundedText(audit.RedactString(boundedText(s, limit)), limit)
}

// truncateRunes cuts s to at most n runes.
func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// frameFieldKeys returns the keys of wire in the order they are kept: the
// protocol fields and the component first, then the others by name, until the
// size bound is reached. whole is false when the bound left fields out.
func frameFieldKeys(wire map[string]string) (keys []string, whole bool) {
	keys = make([]string, 0, len(wire))
	size := 0
	first := append(slices.Clone(stewardLogFrameFields), logging.StewardLogFieldComponent)
	for _, key := range first {
		if value, ok := wire[key]; ok {
			keys = append(keys, key)
			size += len(key) + min(len(value), maxFieldValueBytes)
		}
	}
	others := make([]string, 0, len(wire))
	for key := range wire {
		// A name that is changed by cleaning could turn into a protocol field.
		if !slices.Contains(first, key) && cleanText(key) == key {
			others = append(others, key)
		}
	}
	sort.Strings(others)
	for _, key := range others {
		size += len(key) + min(len(wire[key]), maxFieldValueBytes)
		if size > maxFrameFieldBytes {
			return keys, false
		}
		keys = append(keys, key)
	}
	return keys, true
}

// cleanFrameFields redacts and sanitizes the fields of a frame (ADR-012
// section 6). The protocol fields are not redacted.
func cleanFrameFields(wire map[string]string) map[string]string {
	keys, whole := frameFieldKeys(wire)
	clean := make(map[string]string, len(keys)+2)
	for _, key := range keys {
		switch {
		case slices.Contains(stewardLogFrameFields, key):
			clean[key] = cleanText(wire[key])
		case audit.IsSensitiveKey(key):
			clean[key] = "[REDACTED]"
		default:
			clean[key] = redactText(wire[key], maxFieldValueBytes)
		}
	}
	if !whole {
		clean[fieldsTruncatedField] = "true"
	}
	return clean
}

// mapEvent converts an event to its stored form.
func mapEvent(entry *transportpb.LogEntry, clock frameClock) timeseries.LogEntry {
	return mapFrame(entry, clock, maxEventMessageBytes)
}

// mapFrame converts what events and log frames have in common. The caller stores
// it under the peer's verified identity and tenant: what the frame says about
// either is not used. Message and fields are redacted and sanitized.
func mapFrame(entry *transportpb.LogEntry, clock frameClock, messageLimit int) timeseries.LogEntry {
	fields := cleanFrameFields(entry.GetFields())
	delete(fields, "steward_id")
	delete(fields, logging.StewardLogFieldSent)

	// An entry from the future would stay the newest one of every answer.
	at := clock.now
	if wire := entry.GetTimestamp(); wire != nil && wire.IsValid() {
		reported := wire.AsTime()
		if corrected, ok := clock.correct(reported); ok && !corrected.After(clock.now.Add(maxClockLead)) {
			at = corrected
		}
		if !at.Equal(reported) {
			fields[reportedTimeField] = reported.Format(time.RFC3339Nano)
		}
	}
	return timeseries.LogEntry{
		Source:        timeseries.LogSourceEvent,
		Kind:          timeseries.LogKindEntry,
		Time:          at,
		Received:      clock.now,
		Level:         mapSeverityToLevel(entry.GetLevel()),
		Message:       redactText(entry.GetMessage(), messageLimit),
		CorrelationID: cleanText(entry.GetCorrelationId()),
		Fields:        fields,
	}
}

// frameClock relates the times of a frame to the controller's clock.
type frameClock struct {
	now    time.Time     // when the frame arrived
	offset time.Duration // how far the steward's clock is ahead
}

// clockOffset is how far the steward's clock was ahead of the controller's when it
// sent the frame. known is the offset of the frames before it, which stays while the
// difference is small: a new one for each frame would change the order of entries.
func clockOffset(wire map[string]string, now time.Time, known time.Duration) time.Duration {
	sent, err := time.Parse(time.RFC3339, wire[logging.StewardLogFieldSent])
	if err != nil {
		return 0
	}
	if offset := sent.Sub(now); (offset - known).Abs() >= minClockOffset {
		return offset
	}
	return known
}

// correct returns the steward's time t on the controller's clock, in UTC. ok is false
// when no store can hold it.
func (c frameClock) correct(t time.Time) (corrected time.Time, ok bool) {
	corrected = t.Add(-c.offset).UTC()
	return corrected, !corrected.IsZero() && corrected.Year() >= 1 && corrected.Year() <= 9999
}

// timeIsUnknown reports whether it is not known when the text of the entry e was
// written: the frame had no usable time, or it carries part of a local log file.
func timeIsUnknown(e timeseries.LogEntry) bool {
	return e.Time.Equal(e.Received) || e.Fields[logging.StewardEventSourceField] == logging.StewardEventSourceRepairFlush
}

// logFrame is what one log frame adds to the store: entries, or the time up to
// which its source has arrived.
type logFrame struct {
	source     timeseries.LogSource
	entries    []timeseries.LogEntry
	through    time.Time
	unreadable bool
}

// mapLogFrame maps a frame that carries log_kind. A frame that cannot be read is
// a gap, so that the log does not look complete over it.
func mapLogFrame(entry *transportpb.LogEntry, clock frameClock) logFrame {
	wire := entry.GetFields()
	mapped := mapFrame(entry, clock, maxLogMessageBytes)
	mapped.Epoch = cleanText(wire[logging.StewardLogFieldEpoch])
	seq, seqErr := strconv.ParseUint(wire[logging.StewardLogFieldSeq], 10, 64)
	mapped.Seq = seq

	switch wire[logging.StewardLogFieldSource] {
	case logging.StewardLogSourceSteward:
		mapped.Source = timeseries.LogSourceSteward
	case logging.StewardLogSourceLauncher:
		mapped.Source = timeseries.LogSourceLauncher
	default:
		return unreadableFrame(mapped, timeseries.LogSourceSteward, timeseries.LogSourceLauncher)
	}
	if seqErr != nil || len(mapped.Epoch) > maxEpochBytes {
		// Without its own identity a frame would be taken for a copy of another one,
		// and a batch with a long epoch would be refused each time it is sent.
		mapped.Epoch = ""
		return unreadableFrame(mapped, mapped.Source)
	}
	frame := logFrame{source: mapped.Source}

	switch wire[logging.StewardLogFieldKind] {
	case logging.StewardLogKindEntry:
		frame.entries = []timeseries.LogEntry{logEntryFrame(mapped, wire)}
	case logging.StewardLogKindGap:
		gap, ok := logGapFrame(mapped, wire, clock)
		if !ok {
			return unreadableFrame(mapped, mapped.Source)
		}
		frame.entries = []timeseries.LogEntry{gap}
	case logging.StewardLogKindWatermark:
		through, ok := clock.field(wire, logging.StewardLogFieldThrough)
		if !ok {
			return unreadableFrame(mapped, mapped.Source)
		}
		frame.through = through
	default:
		return unreadableFrame(mapped, mapped.Source)
	}
	return frame
}

// logEntryFrame completes an entry of the log. The frame fields become columns.
func logEntryFrame(mapped timeseries.LogEntry, wire map[string]string) timeseries.LogEntry {
	switch level := wire[logging.StewardLogFieldLevel]; level {
	case "DEBUG", "INFO", "WARN", "ERROR", "FATAL":
		mapped.Level = level
	}
	mapped.Component = mapped.Fields[logging.StewardLogFieldComponent]
	if mapped.Component == "" {
		mapped.Component = string(mapped.Source)
	}
	mapped.Component = truncateRunes(cleanText(mapped.Component), maxComponentRunes)
	for _, name := range append(slices.Clone(stewardLogFrameFields), logging.StewardLogFieldComponent) {
		delete(mapped.Fields, name)
	}
	return mapped
}

// logGapFrame reads a gap; ok is false when its times cannot be read.
func logGapFrame(mapped timeseries.LogEntry, wire map[string]string, clock frameClock) (gap timeseries.LogEntry, ok bool) {
	from, fromOK := clock.field(wire, logging.StewardLogFieldGapFrom)
	to, toOK := clock.field(wire, logging.StewardLogFieldGapTo)
	count, _ := strconv.ParseUint(wire[logging.StewardLogFieldGapCount], 10, 63)
	return gapEntry(mapped, from, to, count), fromOK && toOK
}

// gapEntry is the stored form of a gap.
func gapEntry(mapped timeseries.LogEntry, from, to time.Time, count uint64) timeseries.LogEntry {
	mapped.Kind = timeseries.LogKindGap
	mapped.Time = to
	mapped.Message = ""
	mapped.Fields = map[string]string{
		logging.StewardLogFieldGapFrom:  from.Format(time.RFC3339Nano),
		logging.StewardLogFieldGapTo:    to.Format(time.RFC3339Nano),
		logging.StewardLogFieldGapCount: strconv.FormatUint(count, 10),
	}
	return mapped
}

// gapSpan reads the times of a stored gap.
func gapSpan(gap timeseries.LogEntry) (from, to time.Time) {
	from, err := time.Parse(time.RFC3339, gap.Fields[logging.StewardLogFieldGapFrom])
	if err != nil || from.After(gap.Time) {
		from = gap.Time
	}
	return from, gap.Time
}

// unreadableFrame records a frame as a gap of one entry in each of sources.
func unreadableFrame(mapped timeseries.LogEntry, sources ...timeseries.LogSource) logFrame {
	frame := logFrame{unreadable: true}
	for _, source := range sources {
		gap := gapEntry(mapped, mapped.Time, mapped.Time, 1)
		gap.Source = source
		frame.entries = append(frame.entries, gap)
	}
	return frame
}

// field reads a time field of a frame, corrected as the time of an entry is. A time
// after now is now.
func (c frameClock) field(wire map[string]string, key string) (time.Time, bool) {
	reported, err := time.Parse(time.RFC3339, wire[key])
	if err != nil {
		return time.Time{}, false
	}
	t, ok := c.correct(reported)
	if ok && t.After(c.now) {
		return c.now.UTC(), true
	}
	return t, ok
}

// mapSeverityToLevel converts a transport Severity to a logging level string.
func mapSeverityToLevel(s transportpb.Severity) string {
	switch s {
	case transportpb.Severity_SEVERITY_WARNING:
		return "WARN"
	case transportpb.Severity_SEVERITY_ERROR, transportpb.Severity_SEVERITY_CRITICAL:
		return "ERROR"
	default:
		return "INFO"
	}
}
