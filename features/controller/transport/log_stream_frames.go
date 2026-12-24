// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package transport

import (
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	loggingInterfaces "github.com/cfgis/cfgms/pkg/logging/interfaces"
)

const (
	// maxFrameFieldBytes bounds the keys and values kept from one frame. The
	// file provider cannot read a file that holds an over-long line, so one
	// steward's frame must not be able to write one.
	maxFrameFieldBytes = 64 * 1024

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

// cleanText makes a steward-supplied string safe to store: control characters
// are replaced, the length is bounded and the result is valid UTF-8.
func cleanText(s string) string {
	return strings.ToValidUTF8(logging.SanitizeLogValue(s), "")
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
			size += len(key) + min(len(value), 1024)
		}
	}
	others := make([]string, 0, len(wire))
	for key := range wire {
		if !slices.Contains(first, key) {
			others = append(others, key)
		}
	}
	sort.Strings(others)
	for _, key := range others {
		size += min(len(key), 1024) + min(len(wire[key]), 1024)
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
	keys := frameFieldKeys(wire)
	raw := make(map[string]interface{}, len(keys))
	for _, key := range keys {
		raw[key] = wire[key]
	}
	redacted := audit.RedactMap(raw)
	for _, key := range stewardLogFrameFields {
		if value, ok := raw[key]; ok {
			redacted[key] = value
		}
	}
	clean := make(map[string]interface{}, len(redacted)+1)
	for key, value := range redacted {
		if text, ok := value.(string); ok {
			value = cleanText(text)
		}
		clean[cleanText(key)] = value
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

	// An invalid wire timestamp cannot be encoded by the log provider.
	ts := time.Now()
	if wire := entry.GetTimestamp(); wire != nil && wire.IsValid() {
		ts = wire.AsTime()
	}

	return loggingInterfaces.LogEntry{
		Timestamp:     ts,
		Level:         mapSeverityToLevel(entry.GetLevel()),
		Message:       cleanText(audit.RedactString(entry.GetMessage())),
		TenantID:      tenantID,
		CorrelationID: cleanText(entry.GetCorrelationId()),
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
		mapped.Component = truncateRunes(component, maxColumnRunes)
	}
	mapped.ServiceName = source
	mapped.Fields["service_name"] = source
	mapped.CorrelationID = truncateRunes(mapped.CorrelationID, maxColumnRunes)
	// The database log provider refuses an empty message.
	if mapped.Message == "" {
		mapped.Message = wire[logging.StewardLogFieldKind]
	}
	return mapped, true
}

// readStewardLogKind checks the kind of a log frame and the times it carries. A
// watermark later than now is stored as now.
func readStewardLogKind(wire map[string]string, stored map[string]interface{}, now time.Time) bool {
	switch wire[logging.StewardLogFieldKind] {
	case logging.StewardLogKindEntry:
		return true
	case logging.StewardLogKindWatermark:
		through, err := time.Parse(time.RFC3339, wire[logging.StewardLogFieldThrough])
		if err != nil {
			return false
		}
		if through.After(now) {
			stored[logging.StewardLogFieldThrough] = now.UTC().Format(time.RFC3339Nano)
		}
		return true
	case logging.StewardLogKindGap:
		_, fromErr := time.Parse(time.RFC3339, wire[logging.StewardLogFieldGapFrom])
		_, toErr := time.Parse(time.RFC3339, wire[logging.StewardLogFieldGapTo])
		return fromErr == nil && toErr == nil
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
