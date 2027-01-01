// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"fmt"
	"sync"
	"time"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// lostOutcomeGrace is how long a script job stays open after a sweep first saw its
// queue entry ended. Ending the entry and recording the job's outcome are two
// writes, and the queue does not record when an entry was cancelled.
const lostOutcomeGrace = 10 * time.Minute

// ScriptOutcomeLostDetail is the stored text of a script job closed "no_result"
// because its queue entry ended and no outcome was ever recorded for it. The
// controller does not know what happened, so the text claims neither a send, nor a
// run, nor an expiry.
const ScriptOutcomeLostDetail = "its queue entry ended, the controller holds no result"

// ScriptStartInterruptedDetail is the stored text of a script job closed
// "no_result" because the start of its run stopped midway and the job has no queue
// entry. The controller cannot tell whether the job was ever queued, so the text
// claims nothing about a send or a run on the device.
const ScriptStartInterruptedDetail = "starting its run did not finish, the controller holds no result"

// notDeliveredReasonLost is the stderr of a "not_delivered" job whose reason was
// lost with the write that should have ended the job.
const notDeliveredReasonLost = "not delivered: the reason was not recorded"

// endedEntries remembers, per open job, when this node's sweep first saw its queue
// entry ended. Losing it (a restart) only starts the grace again.
type endedEntries struct {
	mu        sync.Mutex
	firstSeen map[string]time.Time
}

// endedPass is one sweep's view of endedEntries. Only the jobs the sweep saw are
// kept for the next one.
type endedPass struct {
	entries *endedEntries
	seen    map[string]time.Time
}

func (e *endedEntries) begin() *endedPass {
	return &endedPass{entries: e, seen: make(map[string]time.Time)}
}

// graceOver notes that the entry of jobID is ended at now and reports whether it
// was first seen so at least lostOutcomeGrace ago.
func (p *endedPass) graceOver(jobID string, now time.Time) bool {
	p.entries.mu.Lock()
	first, ok := p.entries.firstSeen[jobID]
	p.entries.mu.Unlock()
	if !ok {
		first = now
	}
	p.seen[jobID] = first
	return now.Sub(first) >= lostOutcomeGrace
}

func (p *endedPass) finish() {
	p.entries.mu.Lock()
	defer p.entries.mu.Unlock()
	p.entries.firstSeen = p.seen
}

// closeLostOutcome closes an open job whose queue entry ended without the job's
// outcome being recorded, once lostOutcomeGrace is over. A job whose retry is still
// in the queue is left open: the retry reports its outcome. When the queue cannot
// be read, the job is left open too.
func (m *Manager) closeLostOutcome(job *JobRecord, now time.Time, pass *endedPass) (*scriptmodule.ExpiredActionJob, []error) {
	active, err := m.executionQueue.HasActiveJobEntry(job.DeviceID, job.JobID)
	if err != nil {
		return nil, []error{fmt.Errorf("close job %s: %w", job.JobID, err)}
	}
	if active || !pass.graceOver(job.JobID, now) {
		return nil, nil
	}

	return m.closeWithoutOutcome(job, now, ScriptOutcomeLostDetail)
}

// closeInterruptedStart closes an open job that has no queue entry when its run is
// still pending: a start moves its run to running once every device is queued, so
// this start stopped midway. It is called only for a job older than the queue's
// maximum age. A job of any other run, or of one that cannot be read, stays open:
// its entry can be missing for another reason.
func (m *Manager) closeInterruptedStart(job *JobRecord, now time.Time) (*scriptmodule.ExpiredActionJob, []error) {
	run, err := m.store.GetRun(job.RunID)
	if err != nil {
		return nil, []error{fmt.Errorf("close job %s: read run %s: %w", job.JobID, job.RunID, err)}
	}
	if run.Status != RunStatusPending {
		return nil, nil
	}
	return m.closeWithoutOutcome(job, now, ScriptStartInterruptedDetail)
}

// closeWithoutOutcome ends an open job for which no steward result will come: with
// the result code already stored on it, else "no_result" with noResultDetail.
func (m *Manager) closeWithoutOutcome(job *JobRecord, now time.Time, noResultDetail string) (*scriptmodule.ExpiredActionJob, []error) {
	code, detail := ResultCodeNoResult, noResultDetail
	if job.ResultCode != "" {
		code, detail = job.ResultCode, storedCodeDetail(job.ResultCode)
	}
	closed, errs := m.closeExpiredJob(job, now, func() (string, error) {
		changed, err := m.endWithCode(job, now, code, detail)
		if err != nil || !changed {
			return "", err
		}
		return code, nil
	})
	if closed != nil {
		closed.Detail = detail
	}
	return closed, errs
}

// storedCodeDetail is the text of a job ended with a result code stored earlier.
func storedCodeDetail(code string) string {
	if code == ResultCodeNotDelivered {
		return notDeliveredReasonLost
	}
	return ResultCodeDetail(code)
}

// endWithCode is the compare-and-set of closeWithoutOutcome. A code stored earlier
// ends the job as the interrupted write would have: "deduplicated" cancels it
// (markJobDeduplicated), any other fails it (recordControllerFailure).
func (m *Manager) endWithCode(job *JobRecord, now time.Time, code, detail string) (bool, error) {
	switch job.ResultCode {
	case "":
		return m.store.ExpireJobIfStatus(job.JobID, job.Status, code, detail, now)
	case ResultCodeDeduplicated:
		return m.store.UpdateJobResult(job.JobID, JobStatusCancelled, job.ExecutionID, "", "", 0)
	}
	return m.store.UpdateJobResult(job.JobID, JobStatusFailed, job.ExecutionID, "", detail, 1)
}
