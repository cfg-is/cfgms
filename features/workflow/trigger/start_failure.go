// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import (
	"errors"
	"unicode/utf8"

	"github.com/cfgis/cfgms/features/workflow"
)

// Reasons of a start the check allowed and the engine refused (FireRun.ErrorReason, and
// FireRecord.Reason when every target failed for the same one). A start whose version
// does not verify at admission, one that calls workflows or one with a script step, is
// FireReasonVersionNotVerified; any other failure is FireReasonStartFailed.
const (
	// FireReasonStepNotPermitted: the version's permission list does not allow a step.
	FireReasonStepNotPermitted = "step_not_permitted"
	// FireReasonStepPermissionsUnavailable: the version's permission list could not be read.
	FireReasonStepPermissionsUnavailable = "step_permissions_unavailable"
	// FireReasonInputsInvalid: the run's inputs are not the ones the version declares.
	FireReasonInputsInvalid = "inputs_invalid"
)

// maxErrorDetailBytes caps FireRun.ErrorDetail.
const maxErrorDetailBytes = 512

// startFailureReasons gives each start error the engine or the grant start marks with a
// sentinel its reason; the first match wins.
var startFailureReasons = []struct {
	err    error
	reason string
}{
	{ErrGrantRunRefused, FireReasonGrantRunRefused},
	{workflow.ErrStepNotPermitted, FireReasonStepNotPermitted},
	{workflow.ErrStepPermissionsUnavailable, FireReasonStepPermissionsUnavailable},
	{workflow.ErrCallingVersionNotVerified, FireReasonVersionNotVerified},
	// The fire-time check allows only a published version, so a script step refused at
	// admission means its publication stopped verifying in between.
	{workflow.ErrScriptStepNotRestricted, FireReasonVersionNotVerified},
}

// startFailureOf is the reason of a failed start and, for a refused step or refused
// inputs only, the refusal's own sentence, which names steps or inputs and never a
// value. No other error's text is kept: it may carry anything.
func startFailureOf(err error) (reason, detail string) {
	var step *workflow.StepPermissionError
	if errors.As(err, &step) {
		detail = step.Error()
	}
	if inputs, ok := workflow.AsInputsError(err); ok {
		return FireReasonInputsInvalid, capDetail(inputs.Error())
	}
	for _, known := range startFailureReasons {
		if errors.Is(err, known.err) {
			return known.reason, capDetail(detail)
		}
	}
	return FireReasonStartFailed, ""
}

// capDetail cuts s to maxErrorDetailBytes on a rune boundary.
func capDetail(s string) string {
	if len(s) <= maxErrorDetailBytes {
		return s
	}
	cut := maxErrorDetailBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// failedFireReason is the reason of a fire that started no run: the runs' one reason
// when they all failed for the same, else FireReasonStartFailed.
func failedFireReason(runs []FireRun) string {
	if len(runs) == 0 {
		return FireReasonStartFailed
	}
	for _, run := range runs[1:] {
		if run.ErrorReason != runs[0].ErrorReason {
			return FireReasonStartFailed
		}
	}
	return runs[0].ErrorReason
}

// withoutDetails is runs without their error details, which the history does not keep:
// only the last fire answers them.
func withoutDetails(runs []FireRun) []FireRun {
	out := append([]FireRun(nil), runs...)
	for i := range out {
		out[i].ErrorDetail = ""
	}
	return out
}
