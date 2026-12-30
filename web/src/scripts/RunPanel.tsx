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
 * Run tenant (Epic #6900): a Run in select offers the person's own tenant (the default,
 * sent as no ?tenant=, as cfg sends --tenant only when given) and the tenants below it
 * the console lists for them (useRunTenant). The chosen tenant is sent as ?tenant= on the
 * run-workflow read, the sign begin, the execute and the execution read. Resolve targets
 * counts only the matched stewards of the run tenant (their tenant_id) and says how many
 * of other tenants are left out; a selector that names devices by ID and names one of
 * another tenant is refused by the controller, so the panel says so and Run script stays
 * disabled. Changing the tenant clears the count and the library pick;
 * while a run is in progress (from Run script until it has started or failed) the Run in
 * select and the mode switch are disabled, and the confirm step names the run tenant.
 *
 * Schedule and On event (ScriptTriggerPanel) set up a trigger in the person's own tenant,
 * which resolves the script in its own library chain with no library named: the trigger
 * form is offered from the own-tenant read (no ?tenant=, no ?origin=), whatever Run in or
 * the Library pick say, so changing them never closes a form being filled in. When that
 * read fails while a tenant below or a library is picked (the run shows the picked read),
 * the panel says Schedule and On event are not offered, with the read's error and a Retry.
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
 * unchanged to POST /api/v1/runs/command. Its Resolve targets counts every steward the
 * selector matches, of any tenant, from the total of one steward-list page.
 */
import { useEffect, useRef, useState } from 'react'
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
import {
  countMatchedStewards,
  countRunTenantStewards,
  selectorNamesStewards,
  stewardTenantUnknown,
  useRunTenant,
} from './runTenant.ts'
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
  /** Called when a run has started, with the tenant below the person's own it runs in; '' for their own. */
  onStarted?: (tenant: string) => void
  /** Rises when a version of this script was published, or may have been, while the panel is open. */
  publishSeq?: number
}

interface ConfirmState {
  /** What is about to be signed, as the server built it. */
  envelope: LibraryRunEnvelope
  /** The sentence naming the tenant the run runs in. */
  tenantText: string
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

/**
 * Why Resolve targets gives no count: steward:list is refused, the tenant list could not
 * be read, or it was read and does not tell which tenant the run runs in.
 */
type ResolveUnavailable = 'steward-list' | 'list-unreadable' | 'not-in-list' | null

function resolveUnavailableText(why: Exclude<ResolveUnavailable, null>): string {
  const confirmCount = 'the confirm step shows how many stewards the controller resolved for the signed run'
  if (why === 'steward-list') return `Your permissions do not list stewards; ${confirmCount}`
  if (why === 'list-unreadable') {
    return `The tenant list could not be read, so the stewards of the tenant this run runs in cannot be counted; ${confirmCount}`
  }
  return `The tenant list does not name one tenant this run runs in, so its stewards cannot be counted; ${confirmCount}`
}

/** The refusal of a run whose selector names devices of other tenants by ID. */
function namedElsewhereText(count: number, canPick: boolean): string {
  const head =
    count === 1
      ? 'The run would be refused: 1 device the selector names belongs to another tenant.'
      : `The run would be refused: ${count} devices the selector names belong to another tenant.`
  const pick = canPick ? 'Pick their tenant in Run in, or leave them out of the selector' : 'Leave them out of the selector'
  return `${head} ${pick} to run it.`
}

/** The own-tenant read of the run workflow, as useScriptRunWorkflow answers it. */
interface OwnRunWorkflowRead {
  runWorkflow: ScriptRunWorkflow | null
  holders: string[]
  error: string | null
}

/** Why Schedule and On event are not offered, and whether reading the own tenant again may offer them. */
interface TriggerNote {
  text: string
  retry: boolean
}

/**
 * Why Schedule and On event are not offered although the run is shown, or null: a
 * trigger is set up in the person's own tenant and names no library, so it needs the
 * own-tenant read to find one published script version. While a tenant below or a
 * library is picked the run shows the picked read, so a failed own-tenant read is said
 * here; with neither picked the run shows that read's error itself.
 */
function triggerUnavailableText(
  own: OwnRunWorkflowRead,
  picked: boolean,
  pickedPublished: boolean,
): TriggerNote | null {
  if (own.holders.length > 0) {
    return {
      text: "Schedule and On event are not offered: more than one library of your tenant's chain holds this script, and a trigger names no library.",
      retry: false,
    }
  }
  if (picked && own.error !== null) {
    return {
      text: `Schedule and On event are not offered: a trigger is set up in your own tenant, and reading this script there failed — ${own.error}`,
      retry: true,
    }
  }
  if (pickedPublished && own.runWorkflow !== null && own.runWorkflow.state !== 'published') {
    return {
      text: 'Schedule and On event are not offered: a trigger is set up in your own tenant, where this script version has not been published or approved by a person with a tap.',
      retry: false,
    }
  }
  return null
}

/** The confirm step's sentence naming the run tenant. */
function confirmTenantText(tenantLabel: string | null): string {
  return tenantLabel === null
    ? "It runs in your own tenant, on that tenant's devices only."
    : `It runs in tenant ${tenantLabel}, on that tenant's devices only.`
}

/** The matched stewards of other tenants the run leaves out, and how to run on them. */
function leftOutText(count: number, runTenantLabel: string, canPick: boolean): string {
  const head =
    count === 1
      ? '1 matched steward of another tenant is left out'
      : `${count} matched stewards of other tenants are left out`
  const pick = canPick ? ' Pick their tenant in Run in to run the script there.' : ''
  return `${head}: this run reaches only stewards of ${runTenantLabel}.${pick}`
}

const RUN_WORKFLOW_TEXT: Record<RunWorkflowState, string> = {
  published: 'published — ready to run',
  unpublished:
    'this script version has not been published or approved by a person with a tap — a person with script:publish publishes it with "Publish a script version" on the Scripts page before it can be run',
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

export default function RunPanel({ script, onClose, onStarted, publishSeq = 0 }: RunPanelProps) {
  const [mode, setMode] = useState<'script' | 'command'>('script')
  const [commandText, setCommandText] = useState('')
  const [commandShell, setCommandShell] = useState('bash')
  const [commandConfirm, setCommandConfirm] = useState<CommandConfirmState | null>(null)
  const [selector, setSelector] = useState('')
  const [params, setParams] = useState<Record<string, string>>(() =>
    Object.fromEntries(script.parameters.map((p) => [p.name, '']))
  )
  // The values given for the parameters the script version declares, trimmed: a run's
  // inputs and a trigger's stored inputs.
  const activeParams = Object.fromEntries(
    script.parameters.flatMap((p) => {
      // hasOwn: a name such as "constructor" is a valid parameter name.
      const value = Object.hasOwn(params, p.name) ? params[p.name]!.trim() : ''
      return value ? [[p.name, value]] : []
    })
  )

  const [resolving, setResolving] = useState(false)
  const [resolveError, setResolveError] = useState<string | null>(null)
  const [resolvedCount, setResolvedCount] = useState<number | null>(null)
  // Matched stewards of other tenants than the run tenant, left out of the run.
  const [leftOutCount, setLeftOutCount] = useState(0)
  // Devices of other tenants the selector names by ID: the controller refuses such a run.
  const [namedElsewhere, setNamedElsewhere] = useState(0)
  // The steward listing is refused (a person with workflow:execute and not steward:list), or
  // the run tenant is not known: the run still goes to the stewards of the run tenant the
  // selector matches, without a count to confirm.
  const [resolveUnavailable, setResolveUnavailable] = useState<ResolveUnavailable>(null)
  // Bumped when the selector, the run tenant or the mode changes: a resolve answered after
  // that is dropped, and its paged reads are aborted (no further page is asked for).
  const resolveSeq = useRef(0)
  const resolveAbort = useRef<AbortController | null>(null)

  // The tenant the run runs in: '' is the person's own.
  const [runTenantPick, setRunTenantPick] = useState('')
  const runTenant = useRunTenant(runTenantPick)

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
  // The own-tenant read (no ?tenant=, no ?origin=): where a trigger is set up and resolves
  // the script. It is also the run's read while neither a tenant below nor a library is picked.
  const ownRead = useScriptRunWorkflow(script.id, scriptVersion)
  const picked = runTenant.tenant !== '' || origin !== ''
  const pickedRead = useScriptRunWorkflow(
    script.id,
    picked ? scriptVersion : null,
    origin || undefined,
    runTenant.tenant || undefined,
  )
  const {
    runWorkflow,
    loading: runWorkflowLoading,
    error: runWorkflowError,
    holders: answeredHolders,
  } = picked ? pickedRead : ownRead
  // The holders stay listed once named, so the pick can be changed after it resolves.
  const [holders, setHolders] = useState<string[]>([])
  if (answeredHolders.length > 0 && answeredHolders.join('\n') !== holders.join('\n')) {
    setHolders(answeredHolders)
  }

  // A publish can change the state of the version shown: each read that does not say
  // published is made again. One that does stays, so an open trigger form stays open.
  // A new listed version changes the reads' keys by itself.
  const seenPublishSeq = useRef(publishSeq)
  const { reload: reloadOwn, runWorkflow: ownState } = ownRead
  const { reload: reloadPicked, runWorkflow: pickedState } = pickedRead
  useEffect(() => {
    const rose = publishSeq > seenPublishSeq.current
    seenPublishSeq.current = publishSeq
    if (!rose) return
    if (ownState?.state !== 'published') reloadOwn()
    if (pickedState?.state !== 'published') reloadPicked()
  }, [publishSeq, ownState, pickedState, reloadOwn, reloadPicked])

  /** Drops a resolved count (and a resolve still in flight): the selector or run tenant changed. */
  function clearResolved() {
    resolveSeq.current++
    resolveAbort.current?.abort()
    resolveAbort.current = null
    setResolving(false)
    setResolveError(null)
    setResolvedCount(null)
    setLeftOutCount(0)
    setNamedElsewhere(0)
    setResolveUnavailable(null)
  }

  function changeRunTenant(next: string) {
    clearResolved()
    setRunTenantPick(next)
    // The libraries holding the script are those of the run tenant's chain.
    setOrigin('')
    setHolders([])
    // The select is disabled while a run is in progress, so no confirm is open here; one
    // that were open would be for the other tenant and is declined: nothing is signed.
    confirm?.decide(false)
  }

  /**
   * Counts the matched stewards of the run tenant a script run reaches, and those of other
   * tenants it leaves out (or, with a selector naming devices by ID, is refused for).
   */
  async function countScriptTargets(target: string, stewardTenant: string, signal: AbortSignal, seq: number) {
    const counted = await countRunTenantStewards(target, stewardTenant, signal)
    if (seq !== resolveSeq.current) return
    if (counted === 'refused') {
      setResolveUnavailable('steward-list')
      return
    }
    // With an ID selector every match is a named device: one of another tenant is refused.
    const named = selectorNamesStewards(target)
    setResolvedCount(counted.inTenant)
    setLeftOutCount(named ? 0 : counted.otherTenants)
    setNamedElsewhere(named ? counted.otherTenants : 0)
  }

  /** Counts the stewards an inline command runs on: every match, from one page's total. */
  async function countCommandTargets(target: string, signal: AbortSignal, seq: number) {
    const total = await countMatchedStewards(target, signal)
    if (seq !== resolveSeq.current) return
    if (total === 'refused') setResolveUnavailable('steward-list')
    else setResolvedCount(total)
  }

  async function handleResolve() {
    if (!selector.trim()) {
      setResolveError('Selector is required')
      return
    }
    clearResolved()
    const seq = resolveSeq.current
    // A script runs on the run tenant's stewards only; an inline command on every match.
    const stewardTenant = mode === 'script' ? runTenant.stewardTenant : ''
    if (stewardTenant === null) {
      setResolveUnavailable(stewardTenantUnknown(runTenant))
      return
    }
    const abort = new AbortController()
    resolveAbort.current = abort
    setResolving(true)
    try {
      if (mode === 'script') await countScriptTargets(selector.trim(), stewardTenant, abort.signal, seq)
      else await countCommandTargets(selector.trim(), abort.signal, seq)
    } catch (cause: unknown) {
      if (seq !== resolveSeq.current) return
      setResolveError(
        cause instanceof Error && cause.message ? cause.message : 'Fleet query failed',
      )
    } finally {
      if (seq === resolveSeq.current) setResolving(false)
    }
  }

  function handleRequestRun() {
    if (!selector.trim()) {
      setRunError('Selector is required')
      return
    }
    if (resolvedCount === null && resolveUnavailable === null) {
      setRunError('Resolve target count first')
      return
    }
    if (namedElsewhere > 0) {
      setRunError(namedElsewhereText(namedElsewhere, runTenant.options.length > 0))
      return
    }
    const version = scriptVersion
    if (version === null) {
      setRunError('This script has no version and cannot be run')
      return
    }
    if (runWorkflow === null || runWorkflow.state !== 'published') {
      setRunError('This script version has not been published — a person with script:publish publishes it with "Publish a script version" on the Scripts page before it can be run')
      return
    }
    void runScript({
      selector: selector.trim(),
      params: activeParams,
      scriptName: script.name,
      version,
      runWorkflow,
      origin,
      tenant: runTenant.tenant,
      tenantText: confirmTenantText(runTenant.tenant !== '' ? runTenantLabel : null),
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
    /** The run tenant below the person's own; '' for their own, sent as no ?tenant=. */
    tenant: string
    /** The confirm step's sentence naming the run tenant. */
    tenantText: string
  }) {
    const { runWorkflow: wf, selector: targets, params: runParams, scriptName, version } = request
    const target = { tenant: request.tenant || undefined, origin: request.origin || undefined }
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
        workflowQuery(target),
        (envelope) =>
          new Promise<boolean>((decide) =>
            setConfirm({
              envelope,
              tenantText: request.tenantText,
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
      const execId = await startScriptRun(wf, targets, runParams, proof, target)
      setStartedExecId(execId)
      onStarted?.(request.tenant)
      setActiveRunId(await awaitScriptRunId(wf.workflow_id, execId, request.tenant))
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
      onStarted?.('')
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

  const canResolve =
    selector.trim().length > 0 && !resolving && (runTenant.stewardTenant !== null || !runTenant.loading)
  const runTenantLabel =
    runTenant.tenant !== ''
      ? (runTenant.options.find((t) => t.id === runTenant.tenant)?.label ?? runTenant.tenant)
      : 'your tenant'
  const hasVersion = script.version !== null
  const runWorkflowPublished = runWorkflow?.state === 'published'
  const triggerNote = triggerUnavailableText(ownRead, picked, picked && runWorkflowPublished)
  const canRequestRun =
    hasVersion &&
    runWorkflowPublished &&
    selector.trim().length > 0 &&
    (resolvedCount !== null || resolveUnavailable !== null) &&
    namedElsewhere === 0 &&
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
            disabled={running}
            onClick={() => {
              setMode('script')
              clearResolved()
            }}
            data-testid="mode-script-btn"
          >
            Run script
          </button>
          <button
            type="button"
            className={mode === 'command' ? 'cfg-btn' : 'cfg-btn-secondary'}
            aria-pressed={mode === 'command'}
            disabled={running}
            onClick={() => {
              setMode('command')
              clearResolved()
            }}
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
                clearResolved()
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

        {mode === 'script' && runTenant.error !== null && (
          <div className="cfg-push-row">
            <span className="mono2" data-testid="run-tenant-unavailable">
              The tenants below yours could not be listed, so Run in is not available. The script runs in your own
              tenant.
            </span>
          </div>
        )}

        {mode === 'script' && runTenant.options.length > 0 && (
          <div className="cfg-push-row">
            <label className="cfg-push-field">
              <span className="cfg-push-label">Run in</span>
              <select
                aria-label="Run in"
                value={runTenant.tenant}
                disabled={running}
                onChange={(e) => changeRunTenant(e.target.value)}
                data-testid="run-tenant"
              >
                <option value="">{runTenant.ownLabel}</option>
                {runTenant.options.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.label}
                  </option>
                ))}
              </select>
            </label>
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
                  value={Object.hasOwn(params, p.name) ? params[p.name] : ''}
                  onChange={(e) =>
                    setParams((prev) => ({ ...prev, [p.name]: e.target.value }))
                  }
                  data-testid={`param-input-${p.name}`}
                />
              </div>
            ))}
          </div>
        )}

        {mode === 'script' && triggerNote !== null && (
          <div className="cfg-push-row">
            <span className="mono2" data-testid="script-trigger-unavailable">
              {triggerNote.text}
            </span>
            {triggerNote.retry && (
              <button
                type="button"
                className="cfg-btn-secondary"
                onClick={ownRead.reload}
                data-testid="script-trigger-retry"
              >
                Retry
              </button>
            )}
          </div>
        )}

        {mode === 'script' && ownRead.runWorkflow !== null && ownRead.runWorkflow.state === 'published' && (
          <ScriptTriggerPanel
            runWorkflow={ownRead.runWorkflow}
            selector={selector.trim()}
            params={activeParams}
            chooser={{
              options: runTenant.options,
              available: !runTenant.rootOnly,
              loading: !runTenant.rootOnly && runTenant.loading,
            }}
            rootOnly={runTenant.rootOnly}
            initialScope={runTenant.tenant !== '' ? { mode: 'tenants', tenants: [runTenant.tenant] } : { mode: 'own' }}
          />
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

          {resolvedCount !== null && namedElsewhere > 0 && (
            <span className="cfg-validation-err" data-testid="run-target-named-elsewhere">
              {namedElsewhereText(namedElsewhere, runTenant.options.length > 0)}
            </span>
          )}

          {resolvedCount !== null && leftOutCount > 0 && (
            <span className="mono2" data-testid="run-target-left-out">
              {leftOutText(leftOutCount, runTenantLabel, runTenant.options.length > 0)}
            </span>
          )}

          {resolveUnavailable !== null && (
            <span className="mono2" data-testid="run-resolve-unavailable">
              {resolveUnavailableText(resolveUnavailable)}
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
            <p data-testid="run-confirm-tenant">{confirm.tenantText}</p>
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
