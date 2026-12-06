// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Workflow execution view (Story #2731) — execute, history, live status, cancel.
 *
 * Execute and cancel are consequential actions (runs against real infrastructure,
 * interrupts running execution) — both require an explicit confirm step before the
 * POST is sent.
 *
 * Status polling: handleGetExecution is plain request/response (no SSE). The
 * useExecutionStatus hook polls at EXEC_POLL_INTERVAL until status reaches a
 * terminal value ("completed", "failed", "cancelled").
 *
 * Security A9.1: execution id, workflow name, status, and error text originate
 * from the controller. Every value reaches the DOM as a JSX text node — never
 * dangerouslySetInnerHTML.
 */
import {
  useWorkflowExecutions,
  useExecutionStatus,
  type InputSpec,
  type WorkflowExecution,
  type WorkflowRunRecord,
  type WorkflowTarget,
} from './useWorkflows.ts'
import {
  MAX_FANOUT_TARGETS,
  decodeRunIn,
  encodeRunIn,
  offeredRunIn,
  offeredTenants,
  pruneSelection,
  type RunInChoice,
  type RunTenantOption,
} from './runTenants.ts'
import RunInputsForm from './RunInputsForm.tsx'
import FanoutPanel from './FanoutPanel.tsx'
import RunApprovals from './RunApprovals.tsx'
import {
  FANOUT_ANSWER_LOST,
  LOST_RELOAD_INTERVAL,
  fanoutLostMessage,
  fanoutStateWords,
  lostStartMark,
  startFanout,
  useFanoutList,
  useFollowLostStart,
  type FanoutRecord,
  type LostFanoutStart,
  type LostFollow,
} from './useFanouts.ts'
import {
  RunError,
  buildPayload,
  cancelWorkflowRun,
  initialValues,
  requiredErrors,
  startWorkflowRun,
  withValue,
  withoutError,
  type FieldErrors,
  type InputValues,
} from './runInputs.ts'
import { useEffect, useRef, useState } from 'react'

function execStatusTone(status: string): string {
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

const NO_INPUTS: InputSpec[] = []
const NO_TENANTS: RunTenantOption[] = []

/* The outcome line of a lost start; null while there is nothing to say. */
function lostFollowSentence(follow: LostFollow): string {
  switch (follow.kind) {
    case 'watching':
      return `Looking for the run you sent: this list reloads every ${LOST_RELOAD_INTERVAL / 1000} seconds for up to 5 minutes.`
    case 'maybe':
      return `The list below was read after your request. A run across tenants started around ${follow.startedAt} may be the one you sent.`
    case 'unknown':
      return 'The list below was read after your request, so the console cannot tell which run is new. Check it before sending again.'
    case 'none':
      return 'No new run across tenants appeared in 5 minutes. Use Refresh to check the list before sending again.'
  }
}

function shortId(id: string): string {
  return id.length > 12 ? `${id.slice(0, 12)}…` : id
}
const NON_TERMINAL = new Set(['pending', 'running', 'paused'])

function ExecRow({
  execution,
  onCancel,
}: {
  execution: WorkflowExecution
  onCancel: (id: string) => void
}) {
  const canCancel = NON_TERMINAL.has(execution.status)
  return (
    <tr data-testid="exec-row">
      <td>
        <span className="nm">{execution.id}</span>
      </td>
      <td>
        <span className="mono2">{execution.start_time}</span>
      </td>
      <td>
        <span className={`pill ${execStatusTone(execution.status)}`}>
          <span className="dot" />
          {execution.status}
        </span>
      </td>
      <td>
        <span className="mono2">{execution.current_step || '—'}</span>
      </td>
      <td data-testid="exec-started-by">
        {execution.run_record ? (
          <span className="mono2">
            {execution.run_record.started_by.kind} {execution.run_record.started_by.id}
          </span>
        ) : (
          <span className="mut">—</span>
        )}
      </td>
      <td>
        {canCancel && (
          <button
            type="button"
            className="wf-btn-sm-danger"
            onClick={() => onCancel(execution.id)}
            data-testid="cancel-exec-btn"
          >
            Cancel
          </button>
        )}
      </td>
      <td className="c-spacer" />
    </tr>
  )
}

/* Block of the run record of an execution: who started it, on what authority, which version, where. */
function RunRecordBlock({
  record,
  ranIn,
}: {
  record: WorkflowRunRecord | undefined
  ranIn: string
}) {
  return (
    <dl className="wf-run-record mut" data-testid="run-record">
      {record !== undefined && (
        <>
          <div>
            <dt>Started by</dt>{' '}
            <dd data-testid="run-record-started-by">
              {record.started_by.kind} {record.started_by.id}
            </dd>
          </div>
          <div>
            <dt>Authority</dt> <dd data-testid="run-record-authority">{record.authority || '—'}</dd>
          </div>
          <div>
            <dt>Version</dt> <dd data-testid="run-record-version">{record.version || '—'}</dd>
          </div>
          {record.owner_tenant !== undefined && (
            <div>
              <dt>Owner tenant</dt> <dd data-testid="run-record-owner">{record.owner_tenant}</dd>
            </div>
          )}
          {record.shared && (
            <div>
              <dd data-testid="run-record-shared">shared</dd>
            </div>
          )}
        </>
      )}
      <div>
        <dt>Ran in tenant</dt> <dd data-testid="run-record-tenant">{ranIn}</dd>
      </div>
    </dl>
  )
}

interface WorkflowExecutionViewProps {
  workflowName: string
  /** Holder of the name (origin_tenant of the open entry); sent as ?origin= on every call. */
  origin?: string
  /**
   * Tenants below the caller's own the workflow can be run in. Empty or absent:
   * no "Run in" select is shown and every call acts in the caller's own tenant.
   */
  tenantOptions?: RunTenantOption[]
  /** Label of the caller's own tenant in the "Run in" select. */
  ownTenantLabel?: string
  /**
   * Tenant ID of the caller's own tenant. It is the holder named (`origin`) on every
   * call made for another tenant when the entry names none: the caller's own
   * workflow lives here, and without it the controller cannot tell it from a
   * same-named workflow of the target or a tenant in between.
   */
  ownTenantId?: string
  /**
   * The entry is the caller's own workflow (not read-only, no ancestor origin): "All client
   * tenants" and "Chosen tenants…" join the select when tenants lie below the caller.
   */
  fanoutAllowed?: boolean
  /** Set when the tenants below could not be listed: a notice takes the select's place. */
  tenantsError?: string | null
  /** "name (id)" for a tenant ID in a sentence; the ID alone when unknown. */
  tenantLabel?: (id: string) => string
  /** Declared workflow inputs; rendered as typed fields in the Execute dialog. */
  inputs?: InputSpec[]
  onClose?: () => void
  /** Called with the polled active execution (null until one is started). */
  onExecutionChange?: (e: WorkflowExecution | null) => void
}

export default function WorkflowExecutionView({
  workflowName,
  origin = '',
  tenantOptions = NO_TENANTS,
  ownTenantLabel = 'Your tenant',
  ownTenantId = '',
  fanoutAllowed = false,
  tenantsError = null,
  tenantLabel,
  inputs = NO_INPUTS,
  onClose,
  onExecutionChange,
}: WorkflowExecutionViewProps) {
  // The choice on the Run in select (the caller's own tenant by default). It is an
  // explicit choice of this tab, sent as ?tenant= on execute and on the
  // history, status and cancel calls; it is not the shell's display scope.
  const [choiceState, setChoice] = useState<RunInChoice>({ kind: 'own' })
  const canFanout = fanoutAllowed && tenantOptions.length > 0
  // The choice and the chosen tenants that still apply to the current tenant list: the
  // button count, the confirm step and the POST all read these, never the raw state.
  const choice = offeredRunIn(choiceState, tenantOptions, canFanout)
  const [chosenState, setChosen] = useState<string[]>([])
  const chosen = offeredTenants(chosenState, tenantOptions)
  const fanMode = choice.kind === 'all' || choice.kind === 'chosen'
  // The tenant the single-run calls and the history act in; a fan-out reads the own tenant's history.
  const runTenant = choice.kind === 'tenant' ? choice.id : ''
  const clients = tenantOptions.filter((t) => t.parentId === ownTenantId)
  // What the confirm step names is what is sent: the explicit tenant list, for all clients too.
  const fanTargets = choice.kind === 'all' ? clients.map((t) => t.id) : choice.kind === 'chosen' ? chosen : []
  const overLimit = fanMode && fanTargets.length > MAX_FANOUT_TARGETS
  const labelOf = tenantLabel ?? ((id: string) => id)

  // Why the selection changed without the user: shown until the user changes it or starts a run.
  const [notice, setNotice] = useState<string | null>(null)
  // When the tenant list changes, drop what left it from the stored selection (adjusting
  // state during render on a changed key, the React-documented pattern) and say so.
  const optionsKey = `${canFanout ? 'fan' : 'one'}|${tenantOptions.map((t) => t.id).join('\n')}`
  const [seen, setSeen] = useState<{ key: string; options: RunTenantOption[] }>({ key: optionsKey, options: tenantOptions })
  let nextNotice = notice
  if (seen.key !== optionsKey) {
    const pruned = pruneSelection(choiceState, chosenState, tenantOptions, canFanout)
    const gone = pruned.removedTenant
    const message =
      gone !== null
        ? `${seen.options.find((t) => t.id === gone)?.label ?? labelOf(gone)} is no longer in your tenant list. The run is now set to your own tenant.`
        : pruned.removedChosen > 0
          ? `${pruned.removedChosen} selected tenant${pruned.removedChosen === 1 ? ' is' : 's are'} no longer in your tenant list and ${pruned.removedChosen === 1 ? 'was' : 'were'} removed from the selection.`
          : pruned.modeLost
            ? 'A run across tenants is no longer offered here. The run is now set to your own tenant.'
            : null
    setSeen({ key: optionsKey, options: tenantOptions })
    setChoice(pruned.choice)
    setChosen(pruned.chosen)
    if (message !== null) {
      nextNotice = message
      setNotice(message)
    }
  }
  // A call for another tenant always names its holder: the entry's origin, else the caller's own tenant.
  const targetIn = (t: string): WorkflowTarget => ({ tenant: t, origin: origin || (t ? ownTenantId : '') })
  const historyTarget = targetIn(runTenant)
  const {
    executions,
    loading: exLoading,
    error: exError,
    retry: refreshExecutions,
  } = useWorkflowExecutions(workflowName, historyTarget, tenantLabel)

  // The run followed above the history keeps the tenant it started in, whatever
  // the select shows afterwards.
  const [fanout, setFanout] = useState<{ id: string; initial: FanoutRecord | null } | null>(null)
  // A start whose answer was lost: the list is reloaded until the run shows up there.
  const [lostStart, setLostStart] = useState<LostFanoutStart | null>(null)
  const showFanoutHistory = canFanout || lostStart !== null
  const fanoutHistory = useFanoutList(workflowName, showFanoutHistory)
  const lostFollow = useFollowLostStart(lostStart, fanoutHistory)
  const [activeRun, setActiveRun] = useState<{ id: string; tenant: string } | null>(null)
  const activeExecId = activeRun?.id ?? null
  const activeTarget = targetIn(activeRun?.tenant ?? '')
  const { execution: activeExec } = useExecutionStatus(workflowName, activeExecId, activeTarget, tenantLabel)

  // Keep the latest callback in a ref so a new function identity from the
  // parent does not re-fire the effect; only a changed execution does.
  const onExecutionChangeRef = useRef(onExecutionChange)
  useEffect(() => {
    onExecutionChangeRef.current = onExecutionChange
  })
  useEffect(() => {
    onExecutionChangeRef.current?.(activeExec)
  }, [activeExec])

  const [confirmExecute, setConfirmExecute] = useState(false)
  // Where the open confirm step sends the run; if that changes under it, the step closes.
  // The set of tenants, not their order: a list reloaded in another order changes nothing.
  const targetKey = fanMode ? `fan|${[...fanTargets].sort().join('\n')}` : `one|${runTenant}`
  const [confirmKey, setConfirmKey] = useState('')
  const [confirmCancelId, setConfirmCancelId] = useState<string | null>(null)
  const [cancelTenant, setCancelTenant] = useState<WorkflowTarget>({})
  const [executing, setExecuting] = useState(false)
  const [executeError, setExecuteError] = useState<string | null>(null)
  const [cancelError, setCancelError] = useState<string | null>(null)
  const [inputValues, setInputValues] = useState<InputValues>({})
  const [inputErrors, setInputErrors] = useState<FieldErrors>({})
  const [execVarRows, setExecVarRows] = useState<Array<{ key: string; value: string }>>([])

  if (confirmExecute && !executing && confirmKey !== targetKey) {
    setConfirmExecute(false)
    if (nextNotice === null) {
      setNotice('Where the run goes changed while the confirm step was open. Check it and confirm again.')
    }
  }

  // A start is not idempotent (a second fan-out POST starts every run again): one at a time.
  const startingRef = useRef(false)
  // The list's successful-read count when this view last sent a run across tenants (null:
  // none yet). A lost start takes the list as its baseline only if it was read after that.
  const readsAtLastStartRef = useRef<number | null>(null)

  async function handleConfirmExecute() {
    if (startingRef.current) return
    if (overLimit || (fanMode && fanTargets.length === 0)) return
    const errors = requiredErrors(inputs, inputValues)
    setInputErrors(errors)
    if (Object.keys(errors).length > 0) return
    startingRef.current = true
    setExecuting(true)
    setNotice(null)
    setLostStart(null)
    setExecuteError(null)
    setActiveRun(null)
    const variables: Record<string, string> = {}
    for (const { key, value } of execVarRows) {
      if (key.trim()) variables[key.trim()] = value
    }
    const attempt = lostStartMark(fanoutHistory, readsAtLastStartRef.current)
    // A read open now started before this start: it does not count as read after it.
    if (fanMode) readsAtLastStartRef.current = attempt.reads
    try {
      if (fanMode) {
        const record = await startFanout(
          workflowName,
          { tenants: fanTargets },
          buildPayload(inputs, inputValues),
          variables,
          tenantLabel,
        )
        setConfirmExecute(false)
        setFanout({ id: record.fanout_id, initial: record })
        fanoutHistory.reload()
        return
      }
      const execId = await startWorkflowRun(
        workflowName,
        buildPayload(inputs, inputValues),
        variables,
        historyTarget,
        tenantLabel,
      )
      setConfirmExecute(false)
      setFanout(null)
      setActiveRun(execId === null ? null : { id: execId, tenant: runTenant })
      refreshExecutions()
    } catch (cause: unknown) {
      if (cause instanceof RunError && Object.keys(cause.fieldErrors).length > 0) {
        // Keep the dialog open so the message shows at its field.
        setInputErrors(cause.fieldErrors)
      } else {
        setConfirmExecute(false)
        setExecuteError(
          cause instanceof Error && cause.message ? cause.message : fanMode ? fanoutLostMessage : 'Execute failed',
        )
        if (fanMode) {
          fanoutHistory.reload()
          if (cause instanceof RunError && cause.code === FANOUT_ANSWER_LOST) setLostStart(attempt)
        }
      }
    } finally {
      startingRef.current = false
      setExecuting(false)
    }
  }

  async function handleConfirmCancel() {
    if (!confirmCancelId) return
    const execId = confirmCancelId
    setConfirmCancelId(null)
    setCancelError(null)
    try {
      // A history row belongs to the tenant the history shows; the active run to its own.
      await cancelWorkflowRun(workflowName, execId, cancelTenant, tenantLabel)
      refreshExecutions()
    } catch (cause: unknown) {
      setCancelError(
        cause instanceof Error && cause.message ? cause.message : 'Cancel failed',
      )
    }
  }

  const activeIsNonTerminal =
    activeExec !== null && NON_TERMINAL.has(activeExec.status)

  return (
    <div className="wf-exec-panel" data-testid="workflow-exec-panel">
      <div className="wf-exec-header">
        <h2>Executions: {workflowName}</h2>
        {onClose && (
          <button
            type="button"
            className="wf-exec-close"
            aria-label="Close execution view"
            onClick={onClose}
          >
            ✕
          </button>
        )}
      </div>

      {/* Execute toolbar */}
      <div className="wf-exec-toolbar">
        {tenantsError !== null && (
          <span className="mut" data-testid="run-in-unavailable">
            The tenants below yours could not be listed, so “Run in” is not available. The workflow runs in your own
            tenant.
          </span>
        )}
        {tenantOptions.length > 0 && (
          <label className="wf-run-in">
            Run in{' '}
            <select
              value={encodeRunIn(choice)}
              onChange={(e) => {
                setNotice(null)
                setChoice(decodeRunIn(e.target.value))
              }}
              data-testid="run-in-select"
            >
              <option value={encodeRunIn({ kind: 'own' })}>{ownTenantLabel}</option>
              {tenantOptions.map((t) => (
                <option key={t.id} value={encodeRunIn({ kind: 'tenant', id: t.id })}>
                  {t.label}
                </option>
              ))}
              {canFanout && (
                <option value={encodeRunIn({ kind: 'all' })} disabled={clients.length === 0}>
                  All client tenants
                </option>
              )}
              {canFanout && <option value={encodeRunIn({ kind: 'chosen' })}>Chosen tenants…</option>}
            </select>
          </label>
        )}
        {choice.kind === 'chosen' && (
          <fieldset className="wf-run-tenants" data-testid="fanout-chosen">
            <legend>Tenants</legend>
            {tenantOptions.map((t) => (
              <label key={t.id}>
                <input
                  type="checkbox"
                  checked={chosen.includes(t.id)}
                  onChange={(e) => {
                    const checked = e.target.checked
                    setNotice(null)
                    setChosen((prev) => {
                      const kept = offeredTenants(prev, tenantOptions).filter((x) => x !== t.id)
                      return checked ? [...kept, t.id] : kept
                    })
                  }}
                />{' '}
                {t.label}
              </label>
            ))}
          </fieldset>
        )}
        <button
          type="button"
          className="wf-btn"
          disabled={executing || (fanMode && fanTargets.length === 0) || overLimit}
          onClick={() => {
            setInputValues(initialValues(inputs))
            setInputErrors({})
            setConfirmKey(targetKey)
            setConfirmExecute(true)
          }}
          data-testid="execute-btn"
        >
          {executing
            ? 'Executing…'
            : fanMode
              ? `Run in ${fanTargets.length} tenant${fanTargets.length === 1 ? '' : 's'}`
              : 'Execute'}
        </button>
        {overLimit && (
          <p className="wf-form-error" role="status" data-testid="fanout-over-limit">
            A run across tenants takes at most {MAX_FANOUT_TARGETS} tenants; {fanTargets.length} are selected. Use
            “Chosen tenants…” and send them in groups.
          </p>
        )}
        {notice !== null && (
          <p className="mut" role="status" data-testid="run-in-notice">
            {notice}
          </p>
        )}
        {executeError && (
          <span className="wf-form-error" role="alert" data-testid="execute-error">
            {executeError}
          </span>
        )}
        {cancelError && (
          <span className="wf-form-error" data-testid="cancel-error">
            {cancelError}
          </span>
        )}
      </div>

      {fanout !== null && (
        <FanoutPanel
          fanoutId={fanout.id}
          initial={fanout.initial}
          tenantLabel={tenantLabel ?? ((id) => id)}
          onClose={() => setFanout(null)}
          onOpenRun={(tenantId, executionId) => setActiveRun({ id: executionId, tenant: tenantId })}
        />
      )}

      {/* Active execution status */}
      {activeExec !== null && (
        <div className="wf-exec-status" data-testid="exec-status">
          <span className={`pill ${execStatusTone(activeExec.status)}`}>
            <span className="dot" />
            {activeExec.status}
          </span>
          <span className="wf-exec-id">{activeExecId}</span>
          {activeExec.current_step && (
            <span className="mono2">step: {activeExec.current_step}</span>
          )}
          {activeExec.error && (
            <span className="wf-form-error">{activeExec.error}</span>
          )}
          <RunRecordBlock
            record={activeExec.run_record}
            ranIn={activeExec.tenant_id ?? (activeRun?.tenant || ownTenantId || '—')}
          />
          {activeExec.step_results &&
            Object.keys(activeExec.step_results).length > 0 && (
              <div className="wf-step-results" data-testid="step-results">
                <table className="tbl">
                  <thead>
                    <tr>
                      <th>Step</th>
                      <th>Result</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(activeExec.step_results).map(
                      ([step, result]) => (
                        <tr key={step} data-testid="step-result-row">
                          <td>
                            <span className="nm">{step}</span>
                          </td>
                          <td>
                            <span className="mono2">
                              {JSON.stringify(result)}
                            </span>
                          </td>
                        </tr>
                      ),
                    )}
                  </tbody>
                </table>
              </div>
            )}
          {activeExec.status === 'awaiting_approval' && activeRun !== null && activeRun.tenant !== '' && (
            <RunApprovals tenant={activeRun.tenant} executionId={activeRun.id} />
          )}
          {activeIsNonTerminal && (
            <button
              type="button"
              className="wf-btn-sm-danger"
              onClick={() => {
                setCancelTenant(activeTarget)
                setConfirmCancelId(activeExecId)
              }}
              data-testid="cancel-active-btn"
            >
              Cancel execution
            </button>
          )}
        </div>
      )}

      {showFanoutHistory && (
        <section className="wf-fanout-history" data-testid="fanout-history" aria-labelledby="fanout-history-title">
          <div className="wf-fanout-history-head">
            <h3 id="fanout-history-title">Runs across tenants</h3>
            <button
              type="button"
              className="wf-btn-sm"
              onClick={fanoutHistory.reload}
              disabled={fanoutHistory.loading}
              data-testid="fanout-history-refresh"
            >
              Refresh
            </button>
          </div>
          {lostFollow !== null && (
            <p className="mut" role="status" data-testid="fanout-follow">
              {lostFollowSentence(lostFollow)}
            </p>
          )}
          {fanoutHistory.error !== null && (
            <p className="wf-form-error" role="alert" data-testid="fanout-history-error">
              The runs across tenants could not be listed: {fanoutHistory.error}
            </p>
          )}
          {fanoutHistory.fanouts.length > 0 ? (
            <table className="tbl" aria-label="Runs across tenants">
              <thead>
                <tr>
                  <th scope="col">Run</th>
                  <th scope="col">Started</th>
                  <th scope="col">State</th>
                  <th scope="col">Tenants</th>
                </tr>
              </thead>
              <tbody>
                {fanoutHistory.fanouts.map((f) => (
                  <tr key={f.fanout_id} data-testid="fanout-history-row">
                    <td>
                      <button
                        type="button"
                        className="wf-btn-sm"
                        aria-label={`Open run across tenants ${f.fanout_id}`}
                        onClick={() => setFanout({ id: f.fanout_id, initial: f })}
                      >
                        {shortId(f.fanout_id)}
                      </button>
                    </td>
                    <td>{f.started_at}</td>
                    <td>{fanoutStateWords(f.state)}</td>
                    <td>{f.targets.length}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : fanoutHistory.loading ? (
            <p className="mut" role="status">
              Loading the runs across tenants…
            </p>
          ) : (
            fanoutHistory.error === null && (
              <p className="mut" data-testid="fanout-history-empty">
                No runs across tenants of this workflow yet.
              </p>
            )
          )}
        </section>
      )}

      {/* Execution history */}
      {exLoading ? (
        <div data-testid="exec-history-loading" aria-label="Loading executions">
          {Array.from({ length: 3 }, (_, i) => (
            <div className="skrow" key={i}>
              <span className="skel" style={{ width: '60%' }} />
              <span className="skel" style={{ width: '50%' }} />
              <span className="skel" style={{ width: '35%' }} />
              <span className="skel" style={{ width: '40%' }} />
            </div>
          ))}
        </div>
      ) : exError !== null ? (
        <div className="notice err" role="alert">
          <div className="ic">!</div>
          <h3>Couldn&apos;t load executions</h3>
          <span className="mono2 detail">{exError}</span>
          <button type="button" className="btn" onClick={refreshExecutions}>
            Retry
          </button>
        </div>
      ) : executions.length === 0 ? (
        <div className="notice empty" data-testid="exec-empty">
          <div className="ic">◍</div>
          <h3>No executions yet</h3>
          <p>Click Execute to run this workflow.</p>
        </div>
      ) : (
        <table className="tbl" data-testid="exec-table">
          <thead>
            <tr>
              <th>Execution ID</th>
              <th>Started</th>
              <th>Status</th>
              <th>Current step</th>
              <th>Started by</th>
              <th>Actions</th>
              <th className="c-spacer" aria-hidden="true" />
            </tr>
          </thead>
          <tbody>
            {executions.map((ex) => (
              <ExecRow
                key={ex.id}
                execution={ex}
                onCancel={(id) => {
                  setCancelError(null)
                  setCancelTenant(historyTarget)
                  setConfirmCancelId(id)
                }}
              />
            ))}
          </tbody>
        </table>
      )}

      {/* Confirm execute dialog */}
      {confirmExecute && (
        <div
          className="wf-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="exec-confirm-title"
        >
          <div className="wf-modal">
            <h3 id="exec-confirm-title">Execute {workflowName}?</h3>
            <p>
              This workflow will execute against real infrastructure. Ensure the
              workflow steps are correct before proceeding.
            </p>
            {!fanMode && tenantOptions.length > 0 && (
              <p data-testid="single-confirm-where">
                This runs {workflowName} in{' '}
                {runTenant !== ''
                  ? (tenantOptions.find((t) => t.id === runTenant)?.label ?? labelOf(runTenant))
                  : ownTenantId !== ''
                    ? labelOf(ownTenantId)
                    : ownTenantLabel}
                .
              </p>
            )}
            {fanMode && (
              <p data-testid="fanout-confirm">
                It runs in {fanTargets.length} tenant{fanTargets.length === 1 ? '' : 's'}
                {choice.kind === 'all' ? ' (all client tenants)' : ''}: {fanTargets.map(labelOf).join(', ')}.
                One run starts in each tenant. This cannot be undone by retrying: sending it again starts the runs
                again.
              </p>
            )}
            <RunInputsForm
              inputs={inputs}
              values={inputValues}
              errors={inputErrors}
              onChange={(n, v) => {
                setInputValues((prev) => withValue(prev, n, v))
                setInputErrors((prev) => withoutError(prev, n))
              }}
            />
            <div className="wf-var-editor" data-testid="var-editor">
              <span className="wf-form-label">Variables</span>
              {execVarRows.map((row, idx) => (
                <div key={idx} className="wf-var-row">
                  <input
                    type="text"
                    aria-label={`Variable key ${idx}`}
                    placeholder="key"
                    value={row.key}
                    onChange={(e) =>
                      setExecVarRows((prev) =>
                        prev.map((r, i) =>
                          i === idx ? { ...r, key: e.target.value } : r,
                        ),
                      )
                    }
                    data-testid={`var-key-${idx}`}
                  />
                  <input
                    type="text"
                    aria-label={`Variable value ${idx}`}
                    placeholder="value"
                    value={row.value}
                    onChange={(e) =>
                      setExecVarRows((prev) =>
                        prev.map((r, i) =>
                          i === idx ? { ...r, value: e.target.value } : r,
                        ),
                      )
                    }
                    data-testid={`var-value-${idx}`}
                  />
                  <button
                    type="button"
                    className="wf-btn-sm-danger"
                    aria-label={`Remove variable ${idx}`}
                    onClick={() =>
                      setExecVarRows((prev) => prev.filter((_, i) => i !== idx))
                    }
                    data-testid={`remove-var-row-${idx}`}
                  >
                    ✕
                  </button>
                </div>
              ))}
              <button
                type="button"
                className="wf-btn-sm"
                onClick={() =>
                  setExecVarRows((prev) => [...prev, { key: '', value: '' }])
                }
                data-testid="add-var-row-btn"
              >
                + Add variable
              </button>
            </div>
            <div className="wf-modal-actions">
              <button
                type="button"
                className="wf-btn-secondary"
                onClick={() => setConfirmExecute(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="wf-btn"
                disabled={executing}
                onClick={handleConfirmExecute}
                data-testid="exec-confirm-btn"
              >
                Execute
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Confirm cancel dialog */}
      {confirmCancelId !== null && (
        <div
          className="wf-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="cancel-confirm-title"
        >
          <div className="wf-modal">
            <h3 id="cancel-confirm-title">Cancel execution?</h3>
            <p>
              Cancelling will interrupt the running execution{' '}
              <b>{confirmCancelId}</b>. Steps already completed will not be
              rolled back.
            </p>
            <div className="wf-modal-actions">
              <button
                type="button"
                className="wf-btn-secondary"
                onClick={() => setConfirmCancelId(null)}
              >
                Keep running
              </button>
              <button
                type="button"
                className="wf-btn-danger"
                onClick={handleConfirmCancel}
                data-testid="cancel-confirm-btn"
              >
                Cancel execution
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
