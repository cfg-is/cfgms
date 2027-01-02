// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package terminal

var GetApplicableFilterRules = (*SecurityValidator).getApplicableFilterRules
var GenerateAlert = (*SessionMonitor).generateAlert
var UpdateThreatLevel = (*SessionMonitor).updateThreatLevel
var HandleAuditCommand = (*CommandFilter).handleAuditCommand

// setAcceptHook installs hook between the refusal check and the send of enqueue. Call it
// before the first frame.
func (w *recordingWriter) setAcceptHook(hook func()) { w.acceptHook = hook }
