// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Pause, resume and cancel controls for one row of the batch jobs table.
 * POSTs /api/v1/jobs/{id}/pause|resume|cancel; cancel asks first. The row
 * reports the outcome to its parent, which refreshes the list.
 *
 * Security A9.1: job IDs and server error messages are untrusted-origin data
 * and are rendered as JSX text or aria-label values only.
 */
import { useState } from 'react'
import { controlBatchJob, type BatchJob, type BatchJobAction } from './useScripts.ts'
import ConfirmCancelDialog from './ConfirmCancelDialog.tsx'

export function canPause(job: BatchJob): boolean {
  return job.status === 'running'
}

export function canResume(job: BatchJob): boolean {
  return job.status === 'paused' && job.pause_reason === 'operator'
}

export function canCancel(job: BatchJob): boolean {
  return job.status === 'pending' || job.status === 'running' || job.status === 'paused'
}

export function pauseReasonText(job: BatchJob): string {
  if (job.status !== 'paused') return ''
  switch (job.pause_reason) {
    case 'operator':
      return 'paused by operator'
    case 'step_failed':
      return 'paused: wave failed'
    default:
      return ''
  }
}

interface BatchJobControlsProps {
  job: BatchJob
  /** Called when the request ended; `error` is null on success. */
  onDone: (jobId: string, error: string | null) => void
}

export default function BatchJobControls({ job, onDone }: BatchJobControlsProps) {
  const [busy, setBusy] = useState(false)
  const [confirming, setConfirming] = useState(false)

  async function run(action: BatchJobAction) {
    setConfirming(false)
    setBusy(true)
    let error: string | null = null
    try {
      await controlBatchJob(job.id, action)
    } catch (cause: unknown) {
      error = cause instanceof Error && cause.message ? cause.message : `${action} failed`
    } finally {
      setBusy(false)
    }
    onDone(job.id, error)
  }

  return (
    <>
      {canPause(job) && (
        <button
          type="button"
          className="cfg-btn-secondary"
          disabled={busy}
          aria-label={`Pause job ${job.id}`}
          onClick={() => void run('pause')}
          data-testid="job-pause"
        >
          Pause
        </button>
      )}
      {canResume(job) && (
        <button
          type="button"
          className="cfg-btn-secondary"
          disabled={busy}
          aria-label={`Resume job ${job.id}`}
          onClick={() => void run('resume')}
          data-testid="job-resume"
        >
          Resume
        </button>
      )}
      {canCancel(job) && (
        <button
          type="button"
          className="cfg-btn-danger"
          disabled={busy}
          aria-label={`Cancel job ${job.id}`}
          onClick={() => setConfirming(true)}
          data-testid="job-cancel"
        >
          Cancel
        </button>
      )}
      {confirming && (
        <ConfirmCancelDialog
          titleId={`job-cancel-confirm-title-${job.id}`}
          title="Cancel this batch job?"
          dismissLabel="Keep job"
          confirmLabel="Confirm cancel"
          dismissTestId="job-cancel-dismiss-btn"
          confirmTestId="job-cancel-confirm-btn"
          onDismiss={() => setConfirming(false)}
          onConfirm={() => void run('cancel')}
        >
          <p>
            Job <code>{job.id}</code>
          </p>
          <p>
            A cancelled job cannot be resumed. Stewards which already received the change
            keep it, and a command already sent runs to its end.
          </p>
        </ConfirmCancelDialog>
      )}
    </>
  )
}
