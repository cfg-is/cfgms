// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package transport

import (
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	loggingInterfaces "github.com/cfgis/cfgms/pkg/logging/interfaces"
)

// The file provider cannot read a file that holds a line over 512 KiB, so one
// steward's frame must not be able to write one. JSON may write a byte as six:
// the message and field bounds together stay under that.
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

	// reportedTimeField keeps the steward's own time of an entry whose time was
	// not usable.
	reportedTimeField = "reported_time"

	// maxColumnRunes is the width of the component and correlation_id columns
	// of the database log provider; a longer value fails its whole batch.
	maxColumnRunes = 255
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

// boundedText is s in valid UTF-8 without control characters other than line
// breaks and tabs, cut to at most limit bytes. The provider stores a line break
// escaped, so it cannot forge an entry.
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
// size bound is reached.
func frameFieldKeys(wire map[string]string) []string {
	keys := make([]string, 0, len(wire))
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
			break
		}
		keys = append(keys, key)
	}
	return keys
}

// cleanFrameFields redacts and sanitizes the fields of a frame (ADR-012
// section 6). The protocol fields are not redacted.
func cleanFrameFields(wire map[string]string) map[string]interface{} {
	clean := make(map[string]interface{}, len(wire)+1)
	for _, key := range frameFieldKeys(wire) {
		switch {
		case slices.Contains(stewardLogFrameFields, key):
			clean[key] = cleanText(wire[key])
		case audit.IsSensitiveKey(key):
			clean[key] = "[REDACTED]"
		default:
			clean[key] = redactText(wire[key], maxFieldValueBytes)
		}
	}
	return clean
}

// mapLogEntry converts a transport-layer LogEntry proto to a loggingInterfaces.LogEntry.
// peerID (CN-verified) is always stamped into Fields["steward_id"], overriding
// any wire-supplied value so events are attributable per steward. TenantID is
// always the server-derived registry value. Message and fields are redacted and
// sanitized.
func mapLogEntry(entry *transportpb.LogEntry, peerID, tenantID string) loggingInterfaces.LogEntry {
	fields := cleanFrameFields(entry.GetFields())
	// Stamp CN-verified steward identity (overrides any wire-supplied steward_id).
	fields["steward_id"] = peerID

	// An invalid time cannot be encoded by the log provider, and an entry from
	// the future would stay the newest one of every answer.
	now := time.Now()
	ts := now
	if wire := entry.GetTimestamp(); wire != nil && wire.IsValid() {
		ts = wire.AsTime()
		if ts.After(now.Add(maxClockLead)) {
			fields[reportedTimeField] = ts.Format(time.RFC3339Nano)
			ts = now
		}
	}

	// The database log provider refuses an empty message and a longer
	// correlation_id, and with it the whole batch.
	limit := maxEventMessageBytes
	if _, isLog := entry.GetFields()[logging.StewardLogFieldKind]; isLog {
		limit = maxLogMessageBytes
	}
	message := redactText(entry.GetMessage(), limit)
	if message == "" {
		message = "(no message)"
	}

	return loggingInterfaces.LogEntry{
		Timestamp:     ts,
		Level:         mapSeverityToLevel(entry.GetLevel()),
		Message:       message,
		TenantID:      tenantID,
		CorrelationID: truncateRunes(cleanText(entry.GetCorrelationId()), maxColumnRunes),
		Fields:        fields,
	}
}

// mapLogFrame maps a frame that carries log_kind. ok is false for a frame the
// controller cannot read: an unknown kind or source, or an unreadable time in a
// watermark or gap. now bounds the time a watermark may claim.
func mapLogFrame(entry *transportpb.LogEntry, peerID, tenantID string, now time.Time) (loggingInterfaces.LogEntry, bool) {
	mapped := mapLogEntry(entry, peerID, tenantID)
	wire := entry.GetFields()

	source := wire[logging.StewardLogFieldSource]
	if source != logging.StewardLogSourceSteward && source != logging.StewardLogSourceLauncher {
		return mapped, false
	}
	if !readStewardLogKind(wire, mapped.Fields, now) {
		return mapped, false
	}

	switch level := wire[logging.StewardLogFieldLevel]; level {
	case "DEBUG", "INFO", "WARN", "ERROR", "FATAL":
		mapped.Level = level
	}
	if component, ok := mapped.Fields[logging.StewardLogFieldComponent].(string); ok {
		mapped.Component = truncateRunes(cleanText(component), maxColumnRunes)
	} else {
		mapped.Component = source
	}
	mapped.ServiceName = source
	mapped.Fields["service_name"] = source
	return mapped, true
}

// frameTime reads a time field of a frame and stores it in UTC: an offset that
// time.Parse accepts may be one that no JSON encoder does.
func frameTime(wire map[string]string, stored map[string]interface{}, key string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, wire[key])
	if t = t.UTC(); err != nil || t.Year() < 1 || t.Year() > 9999 {
		return time.Time{}, false
	}
	stored[key] = t.Format(time.RFC3339Nano)
	return t, true
}

// readStewardLogKind checks the kind of a log frame and the times it carries. A
// watermark later than now is stored as now.
func readStewardLogKind(wire map[string]string, stored map[string]interface{}, now time.Time) bool {
	switch wire[logging.StewardLogFieldKind] {
	case logging.StewardLogKindEntry:
		return true
	case logging.StewardLogKindWatermark:
		through, ok := frameTime(wire, stored, logging.StewardLogFieldThrough)
		if ok && through.After(now) {
			stored[logging.StewardLogFieldThrough] = now.UTC().Format(time.RFC3339Nano)
		}
		return ok
	case logging.StewardLogKindGap:
		_, fromOK := frameTime(wire, stored, logging.StewardLogFieldGapFrom)
		_, toOK := frameTime(wire, stored, logging.StewardLogFieldGapTo)
		return fromOK && toOK
	default:
		return false
	}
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
