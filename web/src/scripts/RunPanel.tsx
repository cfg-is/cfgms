// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Run panel (Issue #2988): selector-targeted script run with a confirm step
 * that shows the resolved steward count before committing.
 *
 * Running a library script version now is one act (Epic #6900): the panel reads
 * whether the script version is published (GET .../run-workflow) and shows it. A
 * version a person published or approved with a tap can be run; for any other the
 * panel says so and runs nothing. Run now signs that exact run with one passkey tap
 * (signLibraryRun: the server builds the content and resolves the targets, the
 * confirm step shows both, then the tap) and executes the one-step workflow the
 * controller derives from the script version, at its exact version, with the
 * selector and the parameter values as run inputs and the signature as
 * run_signature (no separate presence tap), waits for the
 * execution to name its run, and RunDetail then renders the run's status and
 * per-device jobs from GET /api/v1/runs/{run_id} and GET /api/v1/runs/{run_id}/jobs,
 * with cancel. Nothing is saved or published at run time. Schedule and On event
 * (ScriptTriggerPanel) set up a trigger of the same workflow version with the same
 * targets and parameter values.
 *
 * Security A9.1: script names, params, run/job output, and status strings are
 * untrusted-origin data — rendered as JSX text nodes only, never
 * dangerouslySetInnerHTML.
 *
 * Destructive-action confirm gate (AC): the Run button only fires after the
 * user sees the number of stewards the signed envelope names and explicitly clicks
 * "Confirm run" — matching the PushPanel pattern (cfg-overlay/cfg-modal). The
 * confirm step also shows the signed parameter values, and the script, version and
 * workflow captured when the operator pressed "Run script", and the run names exactly that workflow version, so it executes only the
 * version the operator was shown. A script with no version cannot be run.
 *
 * "Run command" mode runs an inline ad-hoc command. The admin's passkey signs the
 * envelope (content, shell, resolved targets, nonce, expiry) through signContent; the
 * passkey prompt is the per-action tap, preceded by a confirm step showing the resolved
 * target count and the content. The proof and begin's envelope fields are posted
 * unchanged to POST /api/v1/runs/command.
 */
import { useState } from 'react'
import { apiFetch } from '../api/client.ts'
import SelectorInput from '../shell/SelectorInput.tsx'
import {
  ContentMismatchError,
  ControlHttpError,
  NoPasskeyError,
  SignCancelledError,
  signContent,
  signLibraryRun,
  type LibraryRunEnvelope,
} from '../fleet/signAction.ts'
import { RunError } from '../workflow/runInputs.ts'
import { workflowQuery } from '../workflow/useWorkflows.ts'
import RunDetail from './RunDetail.tsx'
import ScriptTriggerPanel from './ScriptTriggerPanel.tsx'
import {
  awaitScriptRunId,
  ExecutionReadRefusedError,
  formatScriptVersion,
  startScriptRun,
  useScriptRunWorkflow,
  type RunWorkflowState,
  type ScriptMetadata,
  type ScriptRunWorkflow,
} from './useScripts.ts'

interface RunPanelProps {
  script: ScriptMetadata
  onClose: () => void
}

interface ConfirmState {
  /** What is about to be signed, as the server built it. */
  envelope: LibraryRunEnvelope
  selector: string
  scriptName: string
  version: string
  runWorkflow: ScriptRunWorkflow
  decide: (ok: boolean) => void
}

interface CommandConfirmState {
  targetCount: number
  content: string
  shell: string
  decide: (ok: boolean) => void
}

const COMMAND_SHELLS = ['bash', 'sh', 'powershell', 'pwsh', 'cmd']

const RUN_WORKFLOW_TEXT: Record<RunWorkflowState, string> = {
  published: 'published — ready to run',
  unpublished:
    'this script version has not been published or approved by a person with a tap — a person with script:publish publishes it before it can be run',
}

/** The controller's refusals of a run signature; nothing runs on any of them. */
const RUN_SIGNATURE_TEXT: Record<string, string> = {
  RUN_SIGNATURE_REQUIRED: 'Nothing was run: this run needs your passkey signature. Run it again.',
  INVALID_RUN_SIGNATURE: 'Nothing was run: the run signature was malformed. Reload the page and run it again.',
  RUN_SIGNATURE_EXPIRED: 'Nothing was run: your signature for this run expired. Run it again.',
  RUN_SIGNATURE_NOT_VERIFIED:
    'Nothing was run: your signature does not match this run; the script, its parameters or the targets may have changed. Run it again.',
  RUN_SIGNATURE_NONCE_USED: 'Nothing was run: this signature was already used. Run it again to sign a new one.',
  RUN_SIGNATURE_NOT_ALLOWED: 'Nothing was run: this sign-in may not sign this run.',
}

function scriptRunErrorMessage(cause: unknown): string {
  if (cause instanceof SignCancelledError) return 'Passkey prompt cancelled — nothing was run'
  if (cause instanceof NoPasskeyError) {
    return 'A passkey is needed to run a script — register one for this account. Nothing was run.'
  }
  if (cause instanceof ContentMismatchError) {
    return 'Nothing was run: what the controller asked you to sign is not the run you entered'
  }
  if (cause instanceof ControlHttpError) return `Signing failed — ${cause.detail || cause.status}`
  if (cause instanceof RunError && cause.code !== undefined && Object.hasOwn(RUN_SIGNATURE_TEXT, cause.code)) {
    return RUN_SIGNATURE_TEXT[cause.code]!
  }
  return runErrorMessage(cause)
}

function runErrorMessage(cause: unknown): string {
  if (cause instanceof RunError && Object.keys(cause.fieldErrors).length > 0) {
    const fields = Object.entries(cause.fieldErrors).map(([name, msg]) => `${name}: ${msg}`)
    return `${cause.message} (${fields.join('; ')})`
  }
  return cause instanceof Error && cause.message ? cause.message : 'Run failed'
}

function utf8ToBase64(text: string): string {
  let binary = ''
  for (const b of new TextEncoder().encode(text)) binary += String.fromCharCode(b)
  return btoa(binary)
}

export default function RunPanel({ script, onClose }: RunPanelProps) {
  const [mode, setMode] = useState<'script' | 'command'>('script')
  const [commandText, setCommandText] = useState('')
  const [commandShell, setCommandShell] = useState('bash')
  const [commandConfirm, setCommandConfirm] = useState<CommandConfirmState | null>(null)
  const [selector, setSelector] = useState('')
  const [params, setParams] = useState<Record<string, string>>(() =>
    Object.fromEntries(script.parameters.map((p) => [p.name, '']))
  )
  // The parameter values given, trimmed: a run's inputs and a trigger's stored inputs.
  const activeParams = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v.trim()).map(([k, v]) => [k, v.trim()])
  )

  const [resolving, setResolving] = useState(false)
  const [resolveError, setResolveError] = useState<string | null>(null)
  const [resolvedCount, setResolvedCount] = useState<number | null>(null)
  // The steward listing is refused (a person with workflow:execute and not steward:list): the
  // run still goes to the stewards the selector matches, without a count to confirm.
  const [resolveUnavailable, setResolveUnavailable] = useState(false)

  const [confirm, setConfirm] = useState<ConfirmState | null>(null)
  const [running, setRunning] = useState(false)
  const [runError, setRunError] = useState<string | null>(null)
  const [activeRunId, setActiveRunId] = useState<string | null>(null)
  const [startedExecId, setStartedExecId] = useState<string | null>(null)
  // The execution of a run that started but cannot be followed (reading it is refused).
  const [unfollowedExecId, setUnfollowedExecId] = useState<string | null>(null)

  // The library picked when more than one library of the chain holds the script.
  const [origin, setOrigin] = useState('')
  const scriptVersion = formatScriptVersion(script.version)
  const {
    runWorkflow,
    loading: runWorkflowLoading,
    error: runWorkflowError,
    holders: answeredHolders,
  } = useScriptRunWorkflow(script.id, scriptVersion, origin || undefined)
  // The holders stay listed once named, so the pick can be changed after it resolves.
  const [holders, setHolders] = useState<string[]>([])
  if (answeredHolders.length > 0 && answeredHolders.join('\n') !== holders.join('\n')) {
    setHolders(answeredHolders)
  }

  async function handleResolve() {
    if (!selector.trim()) {
      setResolveError('Selector is required')
      return
    }
    setResolving(true)
    setResolveError(null)
    setResolvedCount(null)
    setResolveUnavailable(false)
    try {
      const qp = new URLSearchParams()
      qp.set('limit', '1')
      qp.set('q', selector.trim())
      const response = await apiFetch(`/api/v1/stewards?${qp.toString()}`)
      if (response.status === 403) {
        setResolveUnavailable(true)
        return
      }
      if (!response.ok) throw new Error(`Fleet query failed — ${response.status}`)
      const body = (await response.json()) as Record<string, unknown>
      const data = body?.data as Record<string, unknown> | undefined
      const total = typeof data?.total === 'number' ? data.total : 0
      setResolvedCount(total)
    } catch (cause: unknown) {
      setResolveError(
        cause instanceof Error && cause.message ? cause.message : 'Fleet query failed',
      )
    } finally {
      setResolving(false)
    }
  }

  function handleRequestRun() {
    if (!selector.trim()) {
      setRunError('Selector is required')
      return
    }
    if (resolvedCount === null && !resolveUnavailable) {
      setRunError('Resolve target count first')
      return
    }
    const version = scriptVersion
    if (version === null) {
      setRunError('This script has no version and cannot be run')
      return
    }
    if (runWorkflow === null || runWorkflow.state !== 'published') {
      setRunError('This script version has not been published — a person with script:publish publishes it before it can be run')
      return
    }
    void runScript({
      selector: selector.trim(),
      params: activeParams,
      scriptName: script.name,
      version,
      runWorkflow,
      origin,
    })
  }

  /** Signs the run (confirm, then one passkey tap), starts it and follows its run. */
  async function runScript(request: {
    selector: string
    params: Record<string, string>
    scriptName: string
    version: string
    runWorkflow: ScriptRunWorkflow
    /** The library picked when more than one holds the script; '' when none was needed. */
    origin: string
  }) {
    const { runWorkflow: wf, selector: targets, params: runParams, scriptName, version } = request
    const runOrigin = request.origin || undefined
    setRunning(true)
    setRunError(null)
    setActiveRunId(null)
    setStartedExecId(null)
    setUnfollowedExecId(null)
    let declined = false
    try {
      const proof = await signLibraryRun(
        targets,
        {
          scriptId: script.id,
          version,
          parameters: runParams,
          declaredParameters: script.parameters.map((p) => p.name),
        },
        workflowQuery({ origin: runOrigin }),
        (envelope) =>
          new Promise<boolean>((decide) =>
            setConfirm({
              envelope,
              selector: targets,
              scriptName,
              version,
              runWorkflow: wf,
              decide: (ok) => {
                declined = !ok
                setConfirm(null)
                decide(ok)
              },
            }),
          ),
      )
      const execId = await startScriptRun(wf, targets, runParams, proof, runOrigin)
      setStartedExecId(execId)
      setActiveRunId(await awaitScriptRunId(wf.workflow_id, execId))
    } catch (cause: unknown) {
      if (cause instanceof ExecutionReadRefusedError) {
        // The run started; only following it is refused. Not a failure.
        setUnfollowedExecId(cause.executionId)
      } else if (!declined) {
        // Declining the confirm step is the person's own choice, not an error.
        setRunError(scriptRunErrorMessage(cause))
      }
    } finally {
      setConfirm(null)
      setRunning(false)
    }
  }

  async function handleRunCommand() {
    const target = selector.trim()
    if (!target || !commandText.trim()) {
      setRunError('Selector and command are required')
      return
    }
    setRunning(true)
    setRunError(null)
    setActiveRunId(null)
    try {
      const content = utf8ToBase64(commandText)
      const proof = await signContent(
        target,
        content,
        commandShell,
        (envelope) =>
          new Promise<boolean>((decide) =>
            setCommandConfirm({
              targetCount: envelope.targets.length,
              content: commandText,
              shell: commandShell,
              decide,
            }),
          ),
      )
      const response = await apiFetch('/api/v1/runs/command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target,
          content,
          shell: commandShell,
          targets: proof.targets,
          nonce: proof.nonce,
          expires_at: proof.expires_at,
          webauthn: proof.webauthn,
        }),
      })
      if (!response.ok) {
        throw new Error(`Run failed — ${response.status}`)
      }
      const result = (await response.json()) as Record<string, unknown>
      const data = result?.data as Record<string, unknown> | undefined
      setActiveRunId((data?.run_id as string) || null)
    } catch (cause: unknown) {
      if (cause instanceof SignCancelledError) {
        setRunError('Passkey prompt cancelled — nothing was run')
      } else if (cause instanceof NoPasskeyError) {
        setRunError('No passkey is registered for this account')
      } else if (cause instanceof ControlHttpError) {
        setRunError(`Signing failed — ${cause.status}`)
      } else {
        setRunError(cause instanceof Error && cause.message ? cause.message : 'Run failed')
      }
    } finally {
      setCommandConfirm(null)
      setRunning(false)
    }
  }

  const canRunCommand =
    selector.trim().length > 0 && commandText.trim().length > 0 && !running && !activeRunId

  const canResolve = selector.trim().length > 0 && !resolving
  const hasVersion = script.version !== null
  const runWorkflowPublished = runWorkflow?.state === 'published'
  const canRequestRun =
    hasVersion &&
    runWorkflowPublished &&
    selector.trim().length > 0 &&
    (resolvedCount !== null || resolveUnavailable) &&
    !running &&
    !activeRunId

  return (
    <div className="cfg-push-panel" data-testid="run-panel">
      <div className="cfg-push-form">
        <div className="cfg-push-actions">
          <button
            type="button"
            className={mode === 'script' ? 'cfg-btn' : 'cfg-btn-secondary'}
            aria-pressed={mode === 'script'}
            onClick={() => setMode('script')}
            data-testid="mode-script-btn"
          >
            Run script
          </button>
          <button
            type="button"
            className={mode === 'command' ? 'cfg-btn' : 'cfg-btn-secondary'}
            aria-pressed={mode === 'command'}
            onClick={() => setMode('command')}
            data-testid="mode-command-btn"
          >
            Run command
          </button>
        </div>

        <div className="cfg-push-row">
          <div className="cfg-push-field">
            <span className="cfg-push-label">Target selector</span>
            <SelectorInput
              value={selector}
              onChange={(next) => {
                setSelector(next)
                setResolvedCount(null)
                setResolveUnavailable(false)
              }}
              className="wide"
              ariaLabel="Target selector"
              placeholder="name:web* os:linux tag:prod"
              hintId="run-selector-hint"
              hintTestId="run-selector-syntax"
            />
          </div>
        </div>

        {mode === 'command' && (
          <div className="cfg-push-row">
            <div className="cfg-push-field">
              <span className="cfg-push-label">Shell</span>
              <select
                aria-label="Shell"
                value={commandShell}
                onChange={(e) => setCommandShell(e.target.value)}
                data-testid="command-shell"
              >
                {COMMAND_SHELLS.map((sh) => (
                  <option key={sh} value={sh}>
                    {sh}
                  </option>
                ))}
              </select>
            </div>
            <div className="cfg-push-field">
              <span className="cfg-push-label">Command</span>
              <textarea
                aria-label="Command"
                className="wide mono2"
                rows={4}
                value={commandText}
                onChange={(e) => setCommandText(e.target.value)}
                data-testid="command-content"
              />
            </div>
          </div>
        )}

        {mode === 'script' && hasVersion && (
          <div className="cfg-push-row" data-testid="run-workflow">
            {runWorkflowLoading && (
              <span className="mono2" data-testid="run-workflow-loading">
                Reading the run workflow…
              </span>
            )}
            {runWorkflowError !== null && (
              <span className="cfg-validation-err" data-testid="run-workflow-error">
                {runWorkflowError}
              </span>
            )}
            {holders.length > 0 && (
              <label className="cfg-push-field">
                <span className="cfg-push-label">Library</span>
                <select
                  aria-label="Library"
                  value={origin}
                  onChange={(e) => setOrigin(e.target.value)}
                  data-testid="run-origin"
                >
                  <option value="">Pick the library that holds the script</option>
                  {holders.map((h) => (
                    <option key={h} value={h}>
                      {h}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {runWorkflow !== null && (
              <span className="mono2" data-testid="run-workflow-state">
                Runs through workflow <code>{runWorkflow.workflow_id}</code> version{' '}
                <code>{runWorkflow.workflow_version}</code>: {RUN_WORKFLOW_TEXT[runWorkflow.state]}
              </span>
            )}
          </div>
        )}

        {mode === 'script' && script.parameters.length > 0 && (
          <div className="cfg-push-row">
            {script.parameters.map((p) => (
              <div key={p.name} className="cfg-push-field">
                <span className="cfg-push-label">
                  {p.name}{p.required ? ' *' : ''}
                </span>
                <input
                  type="text"
                  aria-label={p.name}
                  placeholder={p.description || p.name}
                  value={params[p.name] ?? ''}
                  onChange={(e) =>
                    setParams((prev) => ({ ...prev, [p.name]: e.target.value }))
                  }
                  data-testid={`param-input-${p.name}`}
                />
              </div>
            ))}
          </div>
        )}

        {mode === 'script' && runWorkflow !== null && runWorkflowPublished && (
          <ScriptTriggerPanel runWorkflow={runWorkflow} selector={selector.trim()} params={activeParams} />
        )}

        <div className="cfg-push-actions">
          <button
            type="button"
            className="cfg-btn-secondary"
            disabled={!canResolve}
            onClick={handleResolve}
            data-testid="resolve-btn"
          >
            {resolving ? 'Resolving…' : 'Resolve targets'}
          </button>

          {resolvedCount !== null && (
            <span className="cfg-push-count" data-testid="run-target-count">
              {resolvedCount} steward{resolvedCount !== 1 ? 's' : ''} match
            </span>
          )}

          {resolveUnavailable && (
            <span className="mono2" data-testid="run-resolve-unavailable">
              Your permissions do not list stewards; the confirm step shows how many stewards the
              controller resolved for the signed run
            </span>
          )}

          {resolveError && (
            <span className="cfg-validation-err" data-testid="run-resolve-error">
              {resolveError}
            </span>
          )}

          {mode === 'script' && !hasVersion && (
            <span className="cfg-validation-err" data-testid="run-no-version">
              This script has no version and cannot be run
            </span>
          )}

          {mode === 'script' ? (
            <button
              type="button"
              className="cfg-btn"
              disabled={!canRequestRun}
              onClick={handleRequestRun}
              data-testid="run-btn"
            >
              Run script
            </button>
          ) : (
            <button
              type="button"
              className="cfg-btn"
              disabled={!canRunCommand}
              onClick={handleRunCommand}
              data-testid="run-command-btn"
            >
              Sign and run command
            </button>
          )}

          <button
            type="button"
            className="cfg-btn-secondary"
            onClick={onClose}
          >
            Cancel
          </button>
        </div>

        {runError && (
          <div className="cfg-validation-err" data-testid="run-error">
            {runError}
          </div>
        )}

        {running && startedExecId !== null && activeRunId === null && (
          <div className="mono2" data-testid="run-waiting">
            Execution {startedExecId} started — waiting for its run…
          </div>
        )}

        {unfollowedExecId !== null && (
          <div className="mono2" data-testid="run-started-unfollowed">
            The run started as execution <code>{unfollowedExecId}</code>. Following it needs workflow:read,
            which your permissions do not include.
          </div>
        )}

        {activeRunId !== null && <RunDetail key={activeRunId} runId={activeRunId} />}
      </div>

      {commandConfirm !== null && (
        <div
          className="cfg-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="run-command-confirm-title"
        >
          <div className="cfg-modal">
            <h3 id="run-command-confirm-title">Confirm command run</h3>
            <div className="cfg-modal-count" data-testid="run-command-confirm-count">
              {commandConfirm.targetCount} steward{commandConfirm.targetCount !== 1 ? 's' : ''} will
              execute this command
            </div>
            <p>
              Shell: <code>{commandConfirm.shell}</code>
            </p>
            <pre className="mono2" data-testid="run-command-confirm-content">
              {commandConfirm.content}
            </pre>
            <p>You will be asked to confirm with your passkey. Proceed?</p>
            <div className="cfg-modal-actions">
              <button
                type="button"
                className="cfg-btn-secondary"
                onClick={() => {
                  commandConfirm.decide(false)
                  setCommandConfirm(null)
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="cfg-btn-danger"
                onClick={() => {
                  commandConfirm.decide(true)
                  setCommandConfirm(null)
                }}
                data-testid="run-command-confirm-btn"
              >
                Confirm and sign
              </button>
            </div>
          </div>
        </div>
      )}

      {confirm !== null && (
        <div
          className="cfg-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="run-confirm-title"
        >
          <div className="cfg-modal">
            <h3 id="run-confirm-title">Confirm script run</h3>
            <p>
              This will run script <b>{confirm.scriptName}</b> version{' '}
              <code data-testid="run-confirm-version">{confirm.version}</code> against stewards
              matching{' '}
              <code>{confirm.selector}</code>.
            </p>
            <p data-testid="run-confirm-workflow">
              It runs through workflow <code>{confirm.runWorkflow.workflow_id}</code> version{' '}
              <code>{confirm.runWorkflow.workflow_version}</code>.
            </p>
            <div className="cfg-modal-count" data-testid="run-confirm-count">
              {confirm.envelope.targets.length} steward{confirm.envelope.targets.length !== 1 ? 's' : ''} will
              execute this script
            </div>
            {Object.keys(confirm.envelope.parameters).length > 0 && (
              <ul className="mono2" data-testid="run-confirm-params">
                {Object.entries(confirm.envelope.parameters).map(([name, value]) => (
                  <li key={name}>
                    {name} = {value}
                  </li>
                ))}
              </ul>
            )}
            {confirm.envelope.controllerParameters.length > 0 && (
              <p data-testid="run-confirm-controller-params">
                Filled by the controller for each device (the value is not signed):{' '}
                <code>{confirm.envelope.controllerParameters.join(', ')}</code>
              </p>
            )}
            <p>This action will run against active endpoints. You will be asked to sign it with your passkey. Proceed?</p>
            <div className="cfg-modal-actions">
              <button
                type="button"
                className="cfg-btn-secondary"
                onClick={() => confirm.decide(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="cfg-btn-danger"
                onClick={() => confirm.decide(true)}
                data-testid="run-confirm-btn"
              >
                Confirm run
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
