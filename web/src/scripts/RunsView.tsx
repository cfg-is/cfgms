// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Run/job history view (Issue #2988).
 * Consumes GET /api/v1/runs (script-library-backed runs) and GET /api/v1/jobs
 * (batch jobs) from the list endpoints added in Issue #2987. Opening a run
 * renders RunDetail, which reads GET /api/v1/runs/{run_id} and
 * GET /api/v1/runs/{run_id}/jobs and can cancel the run. A run that a workflow
 * execution started (run now of a library script) names the workflow.
 * Opening a batch job renders BatchJobPanel, which reads GET /api/v1/jobs/{id}.
 * Each batch job row can be paused, resumed or cancelled (BatchJobControls);
 * the list, and the open job, are re-read after every action.
 *
 * Security A9.1: run IDs, script refs, job IDs, selectors, and status strings
 * are untrusted-origin data — rendered as JSX text nodes only, never
 * dangerouslySetInnerHTML.
 */
import { useRef, useState } from 'react'
import { useRunList, useJobList } from './useScripts.ts'
import RunDetail from './RunDetail.tsx'
import BatchJobPanel from './BatchJobPanel.tsx'
import BatchJobControls, { pauseReasonText } from './BatchJobControls.tsx'
import ErrorCard from '../shell/ErrorCard.tsx'

export function statusTone(status: string): string {
  switch (status) {
    case 'completed':
    case 'rolled_back':
      return 'ok'
    case 'failed':
    case 'cancelled':
      return 'crit'
    case 'running':
    case 'pending':
    case 'paused':
      return 'warn'
    default:
      return 'neutral'
  }
}

export default function RunsView() {
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null)
  const openerRef = useRef<HTMLButtonElement | null>(null)
  const {
    runs,
    loading: runsLoading,
    error: runsError,
    retry: retryRuns,
  } = useRunList()
  const {
    jobs,
    loading: jobsLoading,
    error: jobsError,
    retry: retryJobs,
    refresh: refreshJobs,
  } = useJobList()
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null)
  const jobOpenerRef = useRef<HTMLButtonElement | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [panelRefresh, setPanelRefresh] = useState(0)

  // A failed action usually means the row was stale (the job moved on), so
  // the list is re-read on failure as well.
  function handleJobAction(jobId: string, error: string | null) {
    setActionError(error)
    refreshJobs()
    if (jobId === selectedJobId) setPanelRefresh((n) => n + 1)
  }

  return (
    <div data-testid="runs-view">
      <h3>Script runs</h3>

      {runsLoading ? (
        <div data-testid="runs-loading" aria-label="Loading runs">
          {Array.from({ length: 3 }, (_, i) => (
            <div className="skrow" key={i}>
              <span className="skel" style={{ width: '50%' }} />
              <span className="skel" style={{ width: '30%' }} />
              <span className="skel" style={{ width: '40%' }} />
            </div>
          ))}
        </div>
      ) : runsError !== null ? (
        <ErrorCard
          heading="Couldn't load runs"
          detail={runsError}
          onRetry={retryRuns}
        />
      ) : runs.length === 0 ? (
        <div className="notice empty" data-testid="runs-empty">
          <div className="ic">◍</div>
          <p>No script runs found.</p>
        </div>
      ) : (
        <table className="tbl" data-testid="runs-table">
          <thead>
            <tr>
              <th>Run ID</th>
              <th>Script</th>
              <th>Status</th>
              <th>Jobs</th>
              <th>Created</th>
              <th className="c-spacer" aria-hidden="true" />
            </tr>
          </thead>
          <tbody>
            {runs.map((r) => (
              <tr key={r.run_id} data-testid="run-row">
                <td>
                  <button
                    type="button"
                    className={selectedRunId === r.run_id ? 'cfg-btn mono2' : 'cfg-btn-secondary mono2'}
                    data-testid="run-open-btn"
                    aria-expanded={selectedRunId === r.run_id}
                    onClick={(event) => {
                      openerRef.current = event.currentTarget
                      setSelectedRunId(r.run_id)
                    }}
                  >
                    {r.run_id}
                  </button>
                </td>
                <td>
                  <span className="nm">{r.script_ref || '—'}</span>
                  {r.workflow_name !== '' && (
                    <span className="mut" data-testid="run-row-workflow">
                      {' '}
                      via {r.workflow_name}
                    </span>
                  )}
                </td>
                <td>
                  <span className={`pill ${statusTone(r.status)}`}>
                    <span className="dot" />
                    {r.status}
                  </span>
                </td>
                <td>
                  <span className="mono2">
                    {r.completed_jobs}/{r.job_count}
                    {r.failed_jobs > 0 ? ` (${r.failed_jobs} failed)` : ''}
                  </span>
                </td>
                <td>
                  <span className="mono2">{r.created_at}</span>
                </td>
                <td className="c-spacer" />
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {selectedRunId !== null && (
        <RunDetail
          key={selectedRunId}
          runId={selectedRunId}
          onClose={() => {
            setSelectedRunId(null)
            openerRef.current?.focus()
          }}
        />
      )}

      <h3>Batch jobs</h3>

      {jobsLoading ? (
        <div data-testid="jobs-loading" aria-label="Loading jobs">
          {Array.from({ length: 3 }, (_, i) => (
            <div className="skrow" key={i}>
              <span className="skel" style={{ width: '50%' }} />
              <span className="skel" style={{ width: '30%' }} />
              <span className="skel" style={{ width: '40%' }} />
            </div>
          ))}
        </div>
      ) : jobsError !== null ? (
        <ErrorCard
          heading="Couldn't load batch jobs"
          detail={jobsError}
          onRetry={retryJobs}
        />
      ) : jobs.length === 0 ? (
        <div className="notice empty" data-testid="jobs-empty">
          <div className="ic">◍</div>
          <p>No batch jobs found.</p>
        </div>
      ) : (
        <table className="tbl" data-testid="jobs-table">
          <thead>
            <tr>
              <th>Job ID</th>
              <th>Selector</th>
              <th>Status</th>
              <th>Targets</th>
              <th>Created</th>
              <th>Actions</th>
              <th className="c-spacer" aria-hidden="true" />
            </tr>
          </thead>
          <tbody>
            {jobs.map((j) => (
              <tr key={j.id} data-testid="job-row">
                <td>
                  <button
                    type="button"
                    className={selectedJobId === j.id ? 'cfg-btn mono2' : 'cfg-btn-secondary mono2'}
                    data-testid="job-open-btn"
                    aria-expanded={selectedJobId === j.id}
                    aria-controls={selectedJobId === j.id ? 'batch-job-panel' : undefined}
                    onClick={(event) => {
                      jobOpenerRef.current = event.currentTarget
                      setSelectedJobId(j.id)
                    }}
                  >
                    {j.id}
                  </button>
                </td>
                <td>
                  <span className="nm">{j.selector || '—'}</span>
                </td>
                <td>
                  <span className={`pill ${statusTone(j.status)}`}>
                    <span className="dot" />
                    {j.status}
                  </span>
                  {pauseReasonText(j) !== '' && (
                    <span className="mono2" data-testid="job-pause-reason">
                      {' '}
                      {pauseReasonText(j)}
                    </span>
                  )}
                </td>
                <td>
                  <span className="mono2">{j.targets.length}</span>
                </td>
                <td>
                  <span className="mono2">{j.created_at}</span>
                </td>
                <td>
                  <BatchJobControls job={j} onDone={handleJobAction} />
                </td>
                <td className="c-spacer" />
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {actionError !== null && (
        <div className="cfg-validation-err" role="alert" data-testid="job-action-error">
          {actionError}
        </div>
      )}

      {selectedJobId !== null && (
        <BatchJobPanel
          key={selectedJobId}
          jobId={selectedJobId}
          refreshKey={panelRefresh}
          onClose={() => {
            setSelectedJobId(null)
            jobOpenerRef.current?.focus()
          }}
        />
      )}
    </div>
  )
}
