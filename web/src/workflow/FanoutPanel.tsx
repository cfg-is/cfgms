// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * FanoutPanel — the result of a run across tenants (Issue #6490): one row per target
 * tenant with its outcome and the live status of its run, polled by useFanout. A
 * started target opens its run in the Run tab's run detail (`onOpenRun`).
 *
 * Security A9.1: tenant names, reasons and error text are rendered as JSX text only.
 */
import { fanoutSummary, reasonInWords, useFanout, type FanoutRecord, type FanoutTarget } from './useFanouts.ts'

function statusWords(status: string): string {
  switch (status) {
    case 'awaiting_approval':
      return 'awaiting approval'
    default:
      return status
  }
}

function outcomeWords(t: FanoutTarget): string {
  if (t.status === 'refused') {
    const why = reasonInWords(t.reason)
    return why !== '' ? `refused: ${why}` : 'refused'
  }
  return t.status === 'pending' ? 'pending (not attempted yet)' : 'started'
}

export default function FanoutPanel({
  fanoutId,
  initial,
  tenantLabel,
  onOpenRun,
  onClose,
}: {
  fanoutId: string
  /** The 202 answer, shown before the first poll returns. */
  initial: FanoutRecord | null
  tenantLabel: (id: string) => string
  onOpenRun: (tenantId: string, executionId: string) => void
  onClose: () => void
}) {
  const { record, error, stopped, abandoned, retry } = useFanout(fanoutId, initial)
  // One alert element per failure run: its text stays the same while polls keep failing.
  const errorLine =
    error !== null ? (
      <div className="wf-fanout-error">
        <span className="wf-form-error" role="alert" data-testid="fanout-error">
          {error}
          {stopped ? ' Updates stopped.' : ''}
        </span>{' '}
        <button type="button" className="wf-btn-sm" onClick={retry} data-testid="fanout-retry">
          Retry
        </button>
      </div>
    ) : null
  if (record === null) {
    return (
      <div className="wf-fanout" data-testid="fanout-panel">
        {error !== null ? (
          errorLine
        ) : (
          <span className="mut" role="status">
            Loading the run across tenants…
          </span>
        )}
        <button type="button" className="wf-btn-sm" onClick={onClose}>
          Close
        </button>
      </div>
    )
  }
  return (
    <div className="wf-fanout" data-testid="fanout-panel">
      <div className="wf-exec-header">
        <h3>Run across tenants</h3>
        <button type="button" className="wf-exec-close" aria-label="Close run across tenants" onClick={onClose}>
          ✕
        </button>
      </div>
      <p role="status" aria-live="polite" data-testid="fanout-summary">
        {fanoutSummary(record.targets)}
        {record.version !== '' && <span className="mut"> · v{record.version}</span>}
      </p>
      {errorLine}
      {abandoned && (
        <p className="wf-form-error" data-testid="fanout-abandoned">
          These tenants were not attempted and will not be resumed.
        </p>
      )}
      <table className="tbl" aria-label="Run across tenants" data-testid="fanout-table">
        <thead>
          <tr>
            <th scope="col">Tenant</th>
            <th scope="col">Outcome</th>
            <th scope="col">Run status</th>
            <th scope="col">Ended</th>
            <th scope="col">Error</th>
          </tr>
        </thead>
        <tbody>
          {record.targets.map((t) => (
            <tr key={t.tenant_id} data-testid="fanout-row">
              <td style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>{tenantLabel(t.tenant_id)}</td>
              <td data-testid="fanout-outcome">{outcomeWords(t)}</td>
              <td data-testid="fanout-run-status">
                {t.execution !== undefined ? statusWords(t.execution.status) : '—'}
                {t.status === 'started' && t.execution_id !== undefined && (
                  <>
                    {' '}
                    <button
                      type="button"
                      className="wf-btn-sm"
                      aria-label={`Open run in ${tenantLabel(t.tenant_id)}`}
                      onClick={() => onOpenRun(t.tenant_id, t.execution_id ?? '')}
                      data-testid="fanout-open-run"
                    >
                      Open run
                    </button>
                  </>
                )}
              </td>
              <td>{t.execution?.end_time ?? '—'}</td>
              <td style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>{t.execution?.error ?? '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
