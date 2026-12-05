// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Batch job detail panel.
 * Consumes GET /api/v1/jobs/{id} and shows the job's waves (steps) with one
 * row per steward in each wave, including which stewards failed. The job is
 * re-read while it is pending or running, and again whenever refreshKey changes.
 * Shows why a job is paused and the operator control actions taken on it.
 *
 * Security A9.1: job IDs, steward IDs, selectors, status strings, rollback job IDs
 * and error text are untrusted-origin data — rendered as JSX text nodes only, never
 * dangerouslySetInnerHTML.
 */
import { useEffect, useRef } from 'react'
import { useBatchJob } from './useScripts.ts'
import { statusTone } from './RunsView.tsx'
import { pauseReasonText } from './BatchJobControls.tsx'

interface BatchJobPanelProps {
  jobId: string
  onClose?: () => void
  /** The parent bumps this after an action on the job so the panel re-reads it. */
  refreshKey?: number
}

export default function BatchJobPanel({ jobId, onClose, refreshKey = 0 }: BatchJobPanelProps) {
  const { job, loading, error, refresh } = useBatchJob(jobId)
  const seenRefreshKey = useRef(refreshKey)
  useEffect(() => {
    if (seenRefreshKey.current === refreshKey) return
    seenRefreshKey.current = refreshKey
    refresh()
  }, [refreshKey, refresh])
  const closeRef = useRef<HTMLButtonElement | null>(null)

  // The panel opens below a table that can be longer than the screen; focusing Close brings it into view.
  useEffect(() => {
    closeRef.current?.focus()
  }, [])

  const steps = job ? [...job.steps].sort((a, b) => a.index - b.index) : []

  return (
    <div
      id="batch-job-panel"
      role="region"
      aria-label="Batch job detail"
      data-testid="batch-job-panel"
    >
      {onClose && (
        <button
          type="button"
          ref={closeRef}
          className="cfg-btn-secondary"
          data-testid="batch-job-close-btn"
          onClick={onClose}
        >
          Close
        </button>
      )}

      {loading && (
        <div className="mono2" data-testid="batch-job-loading">
          Loading batch job…
        </div>
      )}

      {error !== null && (
        <div className="cfg-validation-err" data-testid="batch-job-error">
          {error}
        </div>
      )}

      {job !== null && (
        <>
          <div
            className="cfg-push-status"
            data-testid="batch-job-status"
            style={{ flexWrap: 'wrap' }}
          >
            <span className={`pill ${statusTone(job.status)}`}>
              <span className="dot" />
              {job.status}
            </span>
            {pauseReasonText(job) !== '' && (
              <span className="mono2" data-testid="batch-job-pause-reason">
                {pauseReasonText(job)}
              </span>
            )}
            <span className="mono2">Job ID: {job.id}</span>
            <span className="mono2">Selector: {job.selector || '—'}</span>
            <span className="mono2">Targets: {job.targets.length}</span>
          </div>

          {job.control_actions.length > 0 && (
            <section data-testid="batch-job-control-actions">
              <h4>Control actions</h4>
              <table className="tbl">
                <thead>
                  <tr>
                    <th>Action</th>
                    <th>By</th>
                    <th>At</th>
                  </tr>
                </thead>
                <tbody>
                  {job.control_actions.map((a, pos) => (
                    <tr key={`${a.at}:${pos}`} data-testid="batch-job-control-action">
                      <td>
                        <span className="mono2">{a.action}</span>
                      </td>
                      <td>
                        <span className="mono2">{a.actor || '—'}</span>
                      </td>
                      <td>
                        <span className="mono2">{a.at || '—'}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          {steps.length === 0 ? (
            <p data-testid="batch-job-no-steps">No steps yet.</p>
          ) : (
            steps.map((step, stepPos) => (
              <section key={`${step.index}:${stepPos}`} data-testid="batch-job-step">
                <h4>Wave {step.index}</h4>
                <div className="cfg-push-status" style={{ flexWrap: 'wrap' }}>
                  <span
                    className={`pill ${statusTone(step.status)}`}
                    data-testid="batch-job-step-status"
                  >
                    <span className="dot" />
                    {step.status}
                  </span>
                  <span className="mono2">Started: {step.started_at || '—'}</span>
                  <span className="mono2">Completed: {step.completed_at || '—'}</span>
                  {step.rollback_job_id !== '' && (
                    <span className="mono2" data-testid="batch-job-step-rollback">
                      Rollback job: {step.rollback_job_id}
                    </span>
                  )}
                </div>
                <table className="tbl" data-testid="batch-job-step-table">
                  <thead>
                    <tr>
                      <th>Steward ID</th>
                      <th>Wave</th>
                      <th>Step status</th>
                      <th>Failed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {step.steward_ids.map((stewardId, pos) => (
                      <tr key={`${stewardId}:${pos}`} data-testid="batch-job-steward-row">
                        <td>
                          <span className="mono2">{stewardId}</span>
                        </td>
                        <td>
                          <span className="mono2">{step.index}</span>
                        </td>
                        <td>
                          <span className={`pill ${statusTone(step.status)}`}>
                            <span className="dot" />
                            {step.status}
                          </span>
                        </td>
                        <td data-testid="batch-job-steward-failed">
                          {step.failed_ids.includes(stewardId) ? (
                            <span className="pill crit">
                              <span className="dot" />
                              yes
                            </span>
                          ) : (
                            <span className="mono2">no</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>
            ))
          )}
        </>
      )}
    </div>
  )
}
