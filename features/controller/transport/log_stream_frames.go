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
	// confirmed must not be cut.
	maxEventMessageBytes = 48 * 1024

	// maxLogMessageBytes bounds the message of a log frame.
	maxLogMessageBytes = 8 * 1024

	// maxFrameFieldBytes bounds the names and values kept from one frame, and
	// maxFieldValueBytes one value.
	maxFrameFieldBytes = 16 * 1024
	maxFieldValueBytes = 8 * 1024

	// maxFrameFields is more fields than any log call has. Of a frame with more only
	// the protocol fields and the component are kept, so that the work for one frame stays small.
	maxFrameFields = 1000

	// maxClockLead is how far ahead of the controller an entry may be dated.
	maxClockLead = 5 * time.Minute

	// reportedTimeField keeps the steward's own time of an entry that was dated too
	// far ahead.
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

// boundedText is s in valid UTF-8 with the line ends of Unix and without control
// characters other than those and tabs, cut to at most limit bytes.
func boundedText(s string, limit int) string {
	const cut = "[truncated]"
	whole := len(s) <= 2*limit
	if !whole {
		s = s[:2*limit] // the work does not depend on what was sent
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && unicode.IsControl(r) {
			return '_'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if whole && len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:min(len(s), limit-len(cut))], "") + cut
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
// size bound is reached. whole is false when fields were left out.
func frameFieldKeys(wire map[string]string) (keys []string, whole bool) {
	whole = true
	keys = make([]string, 0, min(len(wire), maxFrameFields))
	size := 0
	first := append(slices.Clone(stewardLogFrameFields), logging.StewardLogFieldComponent)
	for _, key := range first {
		if value, ok := wire[key]; ok {
			keys = append(keys, key)
			size += len(key) + min(len(value), maxFieldValueBytes)
		}
	}
	if len(wire) > maxFrameFields {
		return keys, false
	}
	others := make([]string, 0, len(wire))
	for key := range wire {
		// A name that is changed by cleaning could turn into a protocol field.
		if cleanText(key) != key {
			whole = false
		} else if !slices.Contains(first, key) {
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
	return keys, whole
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
func mapEvent(entry *transportpb.LogEntry, now time.Time) timeseries.LogEntry {
	return mapFrame(entry, now, maxEventMessageBytes)
}

// mapFrame converts what events and log frames have in common. The caller stores
// it under the peer's verified identity and tenant: what the frame says about
// either is not used. Message and fields are redacted and sanitized.
func mapFrame(entry *transportpb.LogEntry, now time.Time, messageLimit int) timeseries.LogEntry {
	fields := cleanFrameFields(entry.GetFields())
	delete(fields, "steward_id")

	// An entry from the future would stay the newest one of every answer. The zero
	// values of a time and of a timestamp are no time.
	at := now
	if wire := entry.GetTimestamp(); wire.IsValid() && !wire.AsTime().IsZero() && !wire.AsTime().Equal(time.Unix(0, 0)) {
		at = wire.AsTime()
		if at.After(now.Add(maxClockLead)) {
			fields[reportedTimeField] = at.Format(time.RFC3339Nano)
			at = now
		}
	}
	return timeseries.LogEntry{
		Source:        timeseries.LogSourceEvent,
		Kind:          timeseries.LogKindEntry,
		Time:          at,
		Received:      now,
		Level:         mapSeverityToLevel(entry.GetLevel()),
		Message:       redactText(entry.GetMessage(), messageLimit),
		CorrelationID: cleanText(entry.GetCorrelationId()),
		Fields:        fields,
	}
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
func mapLogFrame(entry *transportpb.LogEntry, now time.Time) logFrame {
	wire := entry.GetFields()
	mapped := mapFrame(entry, now, maxLogMessageBytes)
	identified := identifyFrame(&mapped, wire)

	switch wire[logging.StewardLogFieldSource] {
	case logging.StewardLogSourceSteward:
		mapped.Source = timeseries.LogSourceSteward
	case logging.StewardLogSourceLauncher:
		mapped.Source = timeseries.LogSourceLauncher
	default:
		return unreadableFrame(mapped, timeseries.LogSourceSteward, timeseries.LogSourceLauncher)
	}
	if !identified {
		return unreadableFrame(mapped, mapped.Source)
	}
	frame := logFrame{source: mapped.Source}

	switch wire[logging.StewardLogFieldKind] {
	case logging.StewardLogKindEntry:
		frame.entries = []timeseries.LogEntry{logEntryFrame(mapped, wire)}
	case logging.StewardLogKindGap:
		gap, ok := logGapFrame(mapped, wire, now)
		if !ok {
			return unreadableFrame(mapped, mapped.Source)
		}
		frame.entries = []timeseries.LogEntry{gap}
	case logging.StewardLogKindWatermark:
		through, ok := frameTime(wire, logging.StewardLogFieldThrough, now)
		if !ok {
			return unreadableFrame(mapped, mapped.Source)
		}
		frame.through = through
	default:
		return unreadableFrame(mapped, mapped.Source)
	}
	return frame
}

// identifyFrame sets the epoch and the number of a frame. It returns false, and sets no
// epoch, when one of them is missing or not usable: with a number alone the frame would
// be taken for a copy of another one, and a long epoch would make the store refuse the
// whole batch each time it is sent.
func identifyFrame(mapped *timeseries.LogEntry, wire map[string]string) bool {
	epoch := cleanText(wire[logging.StewardLogFieldEpoch])
	seq, err := strconv.ParseUint(wire[logging.StewardLogFieldSeq], 10, 64)
	mapped.Seq = seq
	if err != nil || epoch == "" || len(epoch) > timeseries.MaxLogIDLength {
		return false
	}
	mapped.Epoch = epoch
	return true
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

// logGapFrame reads a gap; ok is false when a part of it cannot be read.
func logGapFrame(mapped timeseries.LogEntry, wire map[string]string, now time.Time) (gap timeseries.LogEntry, ok bool) {
	from, fromOK := frameTime(wire, logging.StewardLogFieldGapFrom, now)
	to, toOK := frameTime(wire, logging.StewardLogFieldGapTo, now)
	count, countErr := strconv.ParseUint(wire[logging.StewardLogFieldGapCount], 10, 63)
	return gapEntry(mapped, from, to, count), fromOK && toOK && countErr == nil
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

// frameTime reads a time field of a frame in UTC. A time after now is now.
func frameTime(wire map[string]string, key string, now time.Time) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, wire[key])
	if t = t.UTC(); err != nil || t.IsZero() || t.Year() < 1 || t.Year() > 9999 {
		return time.Time{}, false
	}
	if t.After(now) {
		return now.UTC(), true
	}
	return t, true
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
