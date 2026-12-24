// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package logging

// Field names of a steward log frame on the LogStream RPC. The steward sets them
// in LogEntry.fields and the controller reads them there. A frame without
// StewardLogFieldKind is an event (convergence, script output), not log text.
const (
	// StewardLogFieldKind is one of the StewardLogKind values.
	StewardLogFieldKind = "log_kind"

	// StewardLogFieldSource names the program that wrote the log: one of the
	// StewardLogSource values.
	StewardLogFieldSource = "log_source"

	// StewardLogFieldEpoch and StewardLogFieldSeq identify the frame within its
	// steward and source. A frame sent twice carries the same pair both times.
	// The epoch is a random hex string, the sequence a decimal number.
	StewardLogFieldEpoch = "log_epoch"
	StewardLogFieldSeq   = "log_seq"

	// StewardLogFieldSent is the steward's own clock (RFC 3339) when it sent the
	// frame. The controller corrects the times of the frame by the difference to its
	// own clock. An event may carry it too.
	StewardLogFieldSent = "log_sent"

	// StewardLogFieldLevel is the level as logged (DEBUG, INFO, WARN, ERROR,
	// FATAL); the wire severity cannot carry all of them.
	StewardLogFieldLevel = "log_level"

	// StewardLogFieldComponent is the component that logged the entry.
	StewardLogFieldComponent = "component"

	// StewardLogFieldThrough is set on a watermark: every entry of the source up
	// to this RFC 3339 time was sent or is declared as a gap.
	StewardLogFieldThrough = "log_through"

	// StewardLogFieldGapFrom, StewardLogFieldGapTo (RFC 3339) and
	// StewardLogFieldGapCount are set on a gap: entries that left the bounded
	// store on the endpoint before they could be sent.
	StewardLogFieldGapFrom  = "log_gap_from"
	StewardLogFieldGapTo    = "log_gap_to"
	StewardLogFieldGapCount = "log_gap_count"
)

// The controller sends StewardLogHeader with the value StewardLogHeaderValue at the
// start of every LogStream. An older controller does not: it would confirm log
// frames as if they were events, so a steward sends it none.
const (
	StewardLogHeader      = "cfgms-steward-log"
	StewardLogHeaderValue = "1"
)

// StewardEventSourceField names what an event is about. An event with
// StewardEventSourceRepairFlush carries part of a local log file that a repair is
// about to delete; its time is that of the repair, not that of the text.
const (
	StewardEventSourceField       = "source"
	StewardEventSourceRepairFlush = "repair_flush"
)

// Values of StewardLogFieldKind.
const (
	StewardLogKindEntry     = "entry"
	StewardLogKindWatermark = "watermark"
	StewardLogKindGap       = "gap"
)

// Values of StewardLogFieldSource.
const (
	StewardLogSourceSteward  = "steward"
	StewardLogSourceLauncher = "launcher"
)
