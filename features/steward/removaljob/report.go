// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

const (
	// attemptTimeout bounds one send.
	attemptTimeout = time.Minute
	// The wait between sends doubles from retryFirst to retryMax.
	retryFirst = 5 * time.Second
	retryMax   = 5 * time.Minute
	// finishedFor and failedFor bound the sending of one report.
	finishedFor = time.Hour
	failedFor   = 10 * time.Minute
	// deniedFor bounds the sending after a first answer that denies the report.
	deniedFor = 10 * time.Minute

	maxNotes = stewardremoval.MaxLeftNotes
)

// LeftProgramNote is the note of a finished removal on Windows, where the
// job's own program cannot be deleted while it runs.
const LeftProgramNote = `one inactive copy of the steward program in C:\Program Files\CFGMS-Removal goes at the next restart of the device; restart before you install CFGMS again`

// ReportFunc sends r to the controller of m, once (stewardremoval.Send). An
// error that wraps stewardremoval.ErrRefused ends the retries, one that wraps
// stewardremoval.ErrDenied bounds them to 10 more minutes.
type ReportFunc func(ctx context.Context, m Marker, r stewardremoval.Report) error

// programLocked says whether the job cannot delete its own program now.
func (r *Runner) programLocked() bool { return r.DeleteAtRestart != nil || runtime.GOOS == "windows" }

func (r *Runner) finishedReport(m Marker, left []string) stewardremoval.Report {
	var notes []string
	if r.programLocked() {
		notes = append(cleanNotes(left, maxNotes-1), LeftProgramNote)
	} else {
		notes = cleanNotes(left, maxNotes)
	}
	return stewardremoval.Report{ExecutionID: m.ExecutionID, Outcome: stewardremoval.OutcomeFinished, Left: notes}
}

func failedReport(m Marker) stewardremoval.Report {
	return stewardremoval.Report{
		ExecutionID: m.ExecutionID, Outcome: stewardremoval.OutcomeFailed,
		// The marker is a file: what it holds is fitted to the contract again.
		Reason: failedReason(m.Reason), Left: cleanNotes(m.Left, maxNotes),
	}
}

// deferredReport is that of a failure which the job goes on trying.
func deferredReport(m Marker, reason string, left []string) stewardremoval.Report {
	suffix := "; " + tryAgainNote
	return stewardremoval.Report{
		ExecutionID: m.ExecutionID, Outcome: stewardremoval.OutcomeFailed,
		Reason: stewardremoval.CleanText(failedReason(reason), stewardremoval.MaxReasonBytes-len(suffix)) + suffix,
		Left:   cleanNotes(left, maxNotes),
	}
}

func failedReason(reason string) string {
	if reason = stewardremoval.CleanText(reason, stewardremoval.MaxReasonBytes); reason != "" {
		return reason
	}
	return "the removal failed"
}

// cleanNotes fits at most limit notes into the rules of a report.
func cleanNotes(notes []string, limit int) []string {
	notes = slices.Clone(notes[:min(len(notes), limit)])
	for i := range notes {
		notes[i] = stewardremoval.CleanText(notes[i], stewardremoval.MaxLeftBytes)
	}
	return notes
}

// send sends rep until the controller takes or refuses it, ctx is cancelled or
// limit has passed.
func (r *Runner) send(ctx context.Context, m Marker, rep stewardremoval.Report, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	wait := orDefault(r.RetryFirst, retryFirst)
	denied := false
	for {
		err := r.sendOnce(ctx, m, rep)
		if err == nil || errors.Is(err, stewardremoval.ErrRefused) {
			return err
		}
		if !denied && errors.Is(err, stewardremoval.ErrDenied) {
			denied = true
			var stop context.CancelFunc
			ctx, stop = context.WithTimeout(ctx, orDefault(r.DeniedFor, deniedFor))
			defer stop()
		}
		logger(r.Log).Warn("removaljob: the report was not sent, trying again",
			"error", logging.SanitizeLogValue(err.Error()))
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-time.After(wait):
		}
		wait = min(wait*2, orDefault(r.RetryMax, retryMax))
	}
}

func (r *Runner) sendOnce(ctx context.Context, m Marker, rep stewardremoval.Report) error {
	ctx, cancel := context.WithTimeout(ctx, orDefault(r.AttemptTimeout, attemptTimeout))
	defer cancel()
	return r.Report(ctx, m, rep)
}
