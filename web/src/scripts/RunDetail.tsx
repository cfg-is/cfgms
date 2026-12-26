// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Run detail: one script run with its per-device results and a cancel control.
 * Reads GET /api/v1/runs/{run_id} and GET /api/v1/runs/{run_id}/jobs (polled
 * until the run is terminal) and cancels with DELETE /api/v1/runs/{run_id}
 * after a confirm dialog. A run the script step of a workflow execution started
 * (run now of a library script) also names that workflow and execution, and a
 * run a person signed says who signed it and with which kind of signature.
 *
 * Security A9.1: run IDs, device IDs, statuses, signed_by, signed_by_name, result_detail, note, output, stderr,
 * and server error messages are untrusted-origin data — rendered as JSX text
 * nodes only, never dangerouslySetInnerHTML, and never placed in an attribute
 * other than a React key.
 */
import { useEffect, useRef, useState } from 'react'
import ConfirmCancelDialog from './ConfirmCancelDialog.tsx'
import { cancelRun, RUN_TERMINAL, useRunJobs, useRunStatus, type RunRecord } from './useScripts.ts'

function runStatusTone(status: string): string {
  switch (status) {
    case 'completed':
      return 'ok'
    case 'failed':
    case 'cancelled':
      return 'crit'
    case 'running':
    case 'pending':
      return 'warn'
    default:
      return 'neutral'
  }
}

// runSignedText is the line for a run a person signed: "Signed by <username> (<account
// id>) with a passkey" or "... with a certificate", with the account ID alone when the
// controller sent no name; the same words as cfg steward run-status. A kind this panel
// does not know is shown quoted. null for every other run.
function runSignedText(run: RunRecord): string | null {
  if (run.signature_kind === '' || run.signed_by === '') return null
  let withWhat: string
  switch (run.signature_kind) {
    case 'passkey':
      withWhat = 'a passkey'
      break
    case 'certificate':
      withWhat = 'a certificate'
      break
    default:
      withWhat = `a signature of kind "${run.signature_kind}"`
  }
  const signer = run.signed_by_name === '' ? run.signed_by : `${run.signed_by_name} (${run.signed_by})`
  return `Signed by ${signer} with ${withWhat}`
}

interface RunDetailProps {
  runId: string
  onClose?: () => void
}

const OUTPUT_STYLE = {
  margin: 0,
  maxHeight: '12em',
  maxWidth: '48ch',
  overflow: 'auto',
  whiteSpace: 'pre-wrap',
  overflowWrap: 'anywhere',
} as const

const hashStyle = { wordBreak: 'break-all' as const, whiteSpace: 'normal' as const }

// `.tbl td` is nowrap; an unwrapped detail text makes the table wider than its
// container at narrow widths and squeezes the Output and Stderr columns.
const RESULT_DETAIL_STYLE = { marginLeft: 'var(--space-2)', whiteSpace: 'normal' } as const

export default function RunDetail({ runId, onClose }: RunDetailProps) {
  const { run, error: runError } = useRunStatus(runId)
  const isTerminal = run !== null && RUN_TERMINAL.has(run.status)
  const { jobs, error: jobsError } = useRunJobs(runId, isTerminal)
  const jobsVersioned = jobs.some((j) => j.script_version !== '')
  const signedText = run === null ? null : runSignedText(run)

  const [confirming, setConfirming] = useState(false)
  const [cancelling, setCancelling] = useState(false)
  const [cancelRequested, setCancelRequested] = useState(false)
  const [cancelError, setCancelError] = useState<string | null>(null)

  // The detail opens below a table that can be longer than the screen; focus
  // on the Close button brings it into view.
  const closeRef = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    closeRef.current?.focus()
  }, [])

  function openConfirm() {
    setCancelError(null)
    setConfirming(true)
  }

  async function handleConfirmCancel() {
    setConfirming(false)
    setCancelling(true)
    try {
      await cancelRun(runId)
      setCancelRequested(true)
    } catch (cause: unknown) {
      setCancelError(cause instanceof Error && cause.message ? cause.message : 'Cancel failed')
    } finally {
      setCancelling(false)
    }
  }

  return (
    <div data-testid="run-detail">
      {onClose !== undefined && (
        <button
          type="button"
          ref={closeRef}
          className="cfg-btn-secondary"
          onClick={onClose}
          data-testid="run-detail-close-btn"
        >
          Close
        </button>
      )}

      {run === null && runError === null && (
        <div className="mono2" data-testid="run-detail-loading">
          Loading run…
        </div>
      )}

      {runError !== null && (
        <div className="cfg-validation-err" data-testid="run-detail-error">
          {runError}
        </div>
      )}

      {run !== null && (
        <div className="cfg-push-status" data-testid="run-status" style={{ flexWrap: 'wrap' }}>
          <span className={`pill ${runStatusTone(run.status)}`}>
            <span className="dot" />
            {run.status}
          </span>
          <span className="mono2">Run ID: {runId}</span>
          <span className="mono2">
            Jobs: {run.completed_jobs}/{run.job_count}
            {run.failed_jobs > 0 ? ` (${run.failed_jobs} failed)` : ''}
          </span>
          {run.script_version !== '' && (
            <>
              <span className="mono2" data-testid="run-script-version">
                Version: {run.script_version}
              </span>
              <span className="mono2" style={hashStyle} data-testid="run-script-hash">
                Hash: {run.script_hash}
              </span>
            </>
          )}
          {run.workflow_execution_id !== '' && (
            <span className="mono2" data-testid="run-workflow-execution">
              Workflow: {run.workflow_name} · execution {run.workflow_execution_id}
            </span>
          )}
          {signedText !== null && (
            <span className="mono2" data-testid="run-signed-by">
              {signedText}
            </span>
          )}
          {!isTerminal && !cancelRequested && (
            <button
              type="button"
              className="cfg-btn-danger"
              disabled={cancelling}
              onClick={openConfirm}
              data-testid="run-cancel-btn"
            >
              {cancelling ? 'Cancelling…' : 'Cancel run'}
            </button>
          )}
          {!isTerminal && cancelRequested && (
            <span role="status" data-testid="run-cancel-requested">
              Cancel requested
            </span>
          )}
        </div>
      )}

      {cancelError !== null && (
        <div className="cfg-validation-err" role="alert" data-testid="run-cancel-error">
          {cancelError}
        </div>
      )}

      {jobsError !== null && (
        <div className="cfg-validation-err" data-testid="run-jobs-error">
          {jobsError}
        </div>
      )}

      {jobs.length > 0 && (
        <div
          className="cfg-deployment-breakdown"
          data-testid="run-jobs-table-container"
          style={{ overflowX: 'auto' }}
        >
          <table className="tbl" data-testid="run-jobs-table">
            <thead>
              <tr>
                <th>Steward</th>
                <th>Status</th>
                <th>Exit code</th>
                {jobsVersioned && <th>Version</th>}
                {jobsVersioned && <th>Hash</th>}
                <th>Output</th>
                <th>Stderr</th>
              </tr>
            </thead>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.job_id} data-testid="run-job-row">
                  <td><span className="mono2">{j.device_id}</span></td>
                  <td>
                    <span className={`pill ${runStatusTone(j.status)}`}>
                      <span className="dot" />
                      {j.status}
                    </span>
                    {j.result_detail !== '' && (
                      <span
                        className="mono2"
                        style={RESULT_DETAIL_STYLE}
                        data-testid="run-job-result-detail"
                      >
                        {j.result_detail}
                      </span>
                    )}
                    {j.note !== '' && (
                      <span className="mono2" style={RESULT_DETAIL_STYLE} data-testid="run-job-note">
                        {j.note}
                      </span>
                    )}
                  </td>
                  <td>
                    <span className="mono2" data-testid="run-job-exit-code">
                      {j.exit_code === null ? '—' : j.exit_code}
                    </span>
                  </td>
                  {jobsVersioned && (
                    <td>
                      <span className="mono2" data-testid="run-job-version">{j.script_version}</span>
                    </td>
                  )}
                  {jobsVersioned && (
                    <td>
                      <span className="mono2" style={hashStyle} data-testid="run-job-hash">{j.script_hash}</span>
                    </td>
                  )}
                  <td>
                    {j.output !== '' ? (
                      <pre className="mono2" style={OUTPUT_STYLE} data-testid="run-job-output">
                        {j.output}
                      </pre>
                    ) : (
                      <span className="mono2">—</span>
                    )}
                  </td>
                  <td>
                    {j.stderr !== '' ? (
                      <pre className="mono2" style={OUTPUT_STYLE} data-testid="run-job-stderr">
                        {j.stderr}
                      </pre>
                    ) : (
                      <span className="mono2">—</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {confirming && (
        <ConfirmCancelDialog
          titleId="run-cancel-confirm-title"
          title="Cancel this run?"
          dismissLabel="Keep running"
          confirmLabel="Confirm cancel"
          dismissTestId="run-cancel-dismiss-btn"
          confirmTestId="run-cancel-confirm-btn"
          onDismiss={() => setConfirming(false)}
          onConfirm={handleConfirmCancel}
        >
          <p>
            Run <code>{runId}</code>
          </p>
          <p>
            Jobs that are pending or running are marked cancelled and queued work is
            withdrawn. A script that has already started on a device may still finish.
          </p>
        </ConfirmCancelDialog>
      )}
    </div>
  )
}
