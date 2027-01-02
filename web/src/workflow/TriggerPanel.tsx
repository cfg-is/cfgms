// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Trigger panel (Story #2731, Story #2986) — list, create, edit, delete, and
 * enable/disable workflow triggers.
 * Covers the RegisterTriggerRoutes surface: GET/POST /api/v1/triggers,
 * GET/PUT/DELETE /api/v1/triggers/{id}, and POST /api/v1/triggers/{id}/enable|disable.
 *
 * Owner and pinned version (Issue #6490): every trigger runs one pinned published
 * workflow version, started on its owner's authority. The list shows both, marks a
 * trigger that does not run (no owner, no pinned version, stopped) and its last
 * fire; Claim (POST /api/v1/triggers/{id}/claim) makes the caller the owner and
 * pins a version; Run now (POST /api/v1/triggers/{id}/execute) answers a refused
 * fire with its reason. The console does not know the signed-in account's ID (the
 * web session carries the username only), so owners show as the controller's
 * account ID and every row offers "Claim / take over".
 *
 * Security A9.1: trigger id, name, type, workflow_name, schedule expression, and
 * webhook path originate from user-supplied content. Every value reaches the DOM
 * as a JSX text node or controlled input value — never dangerouslySetInnerHTML.
 */
import { useEffect, useId, useRef, useState } from 'react'
import { apiFetch } from '../api/client.ts'
import FanoutPanel from './FanoutPanel.tsx'
import TriggerScopeFields, {
  DEFAULT_SCOPE_AUTHORITY,
  effectiveScopeAuthority,
  type TenantChooser,
  scopeAuthorityProblem,
  scopeAuthoritySummary,
  type ScopeAuthority,
} from './TriggerScopeFields.tsx'
import type { RunTenantOption } from './runTenants.ts'
import {
  parseTriggerItem,
  useTriggerList,
  type TriggerAuthority,
  type TriggerFireRun,
  type TriggerItem,
  type TriggerScope,
} from './useWorkflows.ts'
import {
  TriggerRequestError,
  addScopeAndAuthority,
  claimTrigger,
  isPinnableVersion,
  latestPublishedVersion,
  runTriggerNow,
  saveTrigger,
  triggerReasonSentence,
  stoppedSentence,
} from './useTriggers.ts'
import { parseApiError, publicationNote } from './workflowErrors.ts'

/* The types this form can set up; it has no fields for the SIEM settings a siem trigger needs. */
const TRIGGER_TYPES = ['schedule', 'webhook', 'manual']

function triggerStatusTone(status: string): string {
  switch (status) {
    case 'active':
      return 'ok'
    case 'inactive':
    case 'paused':
      return 'neutral'
    case 'error':
      return 'crit'
    default:
      return 'neutral'
  }
}

const VERSION_HELP =
  'A trigger always runs this published version. Publishing a newer version does not change it.'
const CLAIM_REACTIVATES = 'A trigger the controller had stopped becomes active again.'
const CLAIM_SENTENCE =
  'You become the owner. A later change to your access does not stop the trigger; only a revocation of what you set up does.'

/* Why a version cannot be pinned, or null when it can. */
function versionProblem(version: string): string | null {
  const v = version.trim()
  if (v === '') return 'Workflow version is required'
  if (!isPinnableVersion(v)) return 'Workflow version must be MAJOR.MINOR.PATCH, for example 1.2.0'
  return null
}

function timeLabel(iso: string): string {
  const d = new Date(iso)
  return iso === '' || Number.isNaN(d.getTime()) ? iso : d.toLocaleString()
}

function errorText(cause: unknown, fallback: string): string {
  return cause instanceof Error && cause.message ? cause.message : fallback
}

/*
 * The markers of a trigger that does not run: a stopped record marks it stopped even
 * when attention is absent; attention values are added on top, each once. Missing
 * owner or workflow_version alone marks nothing (an old controller sends neither).
 * A value this console does not know shows as sent.
 */
function attentionMarkers(t: TriggerItem): { key: string; text: string; tone: string }[] {
  const values = t.stopped !== undefined ? ['stopped', ...(t.attention ?? [])] : (t.attention ?? [])
  const seen = new Set<string>()
  const markers: { key: string; text: string; tone: string }[] = []
  for (const a of values) {
    if (seen.has(a)) continue
    seen.add(a)
    switch (a) {
      case 'owner_unknown':
        markers.push({ key: a, text: 'No owner: does not run until claimed', tone: 'warn' })
        break
      case 'not_pinned':
        markers.push({ key: a, text: 'No pinned version: does not run', tone: 'warn' })
        break
      case 'stopped': {
        // No stopped record: error_handling stopped the schedule, and status_reason says so.
        // When the trigger also cannot run, status_reason says both and shows once, there.
        const reason = values.includes('cannot_run') ? undefined : t.status_reason
        const why = t.stopped?.reason ? stoppedSentence(t.stopped) : reason
        markers.push({ key: a, text: why ? `Stopped: ${why}` : 'Stopped', tone: 'crit' })
        break
      }
      case 'schedule_off':
        markers.push({ key: a, text: 'Schedule is off: no run starts at its times. To turn it on, edit the trigger.', tone: 'warn' })
        break
      case 'cannot_run':
        markers.push({ key: a, text: `Does not run: ${t.status_reason ?? 'the controller could not set it up'}`, tone: 'crit' })
        break
      default:
        markers.push({ key: a, text: a, tone: 'neutral' })
    }
  }
  return markers
}

/* The version to pin, with the line that says a trigger keeps it (form and claim dialog). */
function VersionField({
  value,
  onChange,
  testId,
}: {
  value: string
  onChange: (value: string) => void
  testId: string
}) {
  const id = useId()
  return (
    <div className="wf-form-field wf-trigger-version-field">
      <label className="wf-form-label" htmlFor={id}>
        Workflow version *
      </label>
      <input
        id={id}
        type="text"
        placeholder="1.0.0"
        inputMode="decimal"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        data-testid={testId}
      />
      <span className="mut" data-testid="trigger-version-help">
        {VERSION_HELP}
      </span>
    </div>
  )
}

interface TriggerPanelProps {
  onClose: () => void
  /*
   * When set (the workflow drawer's Schedule tab), the list shows only this
   * workflow's triggers and a new trigger's workflow field defaults to it. Left out
   * (the Triggers page), the list shows every trigger of the tenant.
   */
  workflowName?: string
  /*
   * Tenants below the user's own (runTenants.tenantsBelow), offered for "Runs in";
   * empty (the default) offers only this tenant. The drawer passes the Run tab's list.
   */
  tenantOptions?: RunTenantOption[]
  /** The tenant list behind tenantOptions is still loading. */
  tenantsLoading?: boolean
  /** Why the tenant list could not be read: a stored clients or tenants scope is then read-only and kept. */
  tenantsError?: string | null
  /** The user is root-scoped or in the root tenant: a trigger runs only in its own tenant. */
  rootOnly?: boolean
}

/* The scope and authority a trigger answer carries, as the fields edit them. */
function scopeAuthorityOf(trigger: Record<string, unknown>): ScopeAuthority {
  const parsed = parseTriggerItem({ ...trigger, id: 'x' })
  return {
    scope: parsed?.scope ?? { mode: 'own' },
    authority: parsed?.authority?.kind === 'grant'
      ? { kind: 'grant', grant_id: parsed.authority.grant_id ?? '' }
      : { kind: 'owner' },
    storedGrantId: parsed?.authority?.kind === 'grant' ? (parsed.authority.grant_id ?? '') : '',
  }
}

/* What an edit sends back as it was read: the stored inputs, schedule and webhook. */
interface StoredParts {
  variables?: Record<string, unknown>
  schedule?: Record<string, unknown>
  webhook?: Record<string, unknown>
  hidden?: Record<string, unknown>
}

/** Trigger settings the form does not show: an edit sends them back as they were read. */
const HIDDEN_FIELDS = [
  'workflow_path',
  'timeout',
  'concurrency',
  'conditions',
  'error_handling',
  'monitoring',
  'tags',
  'siem',
]

function hiddenFieldsOf(trigger: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(trigger).filter(([name]) => HIDDEN_FIELDS.includes(name)))
}

function objectOrUndefined(v: unknown): Record<string, unknown> | undefined {
  return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined
}

interface TriggerForm {
  name: string
  type: string
  workflowName: string
  description: string
  scheduleExpression: string
  scheduleTimezone: string
  scheduleOn: boolean
  webhookPath: string
  workflowVersion: string
}

function defaultForm(workflowName = ''): TriggerForm {
  return {
    name: '',
    type: 'manual',
    workflowName,
    description: '',
    scheduleExpression: '',
    scheduleTimezone: '',
    scheduleOn: true,
    webhookPath: '',
    workflowVersion: '',
  }
}

export default function TriggerPanel({
  onClose,
  workflowName,
  tenantOptions,
  tenantsLoading = false,
  tenantsError = null,
  rootOnly = false,
}: TriggerPanelProps) {
  // No tenant list here (the builder) or a root-only user: a stored scope is read-only.
  const chooser: TenantChooser = {
    options: tenantOptions ?? [],
    available: tenantOptions !== undefined && tenantsError === null && !rootOnly,
    loading: tenantOptions !== undefined && tenantsError === null && !rootOnly && tenantsLoading,
    failed: tenantsError !== null,
  }
  const [formSA, setFormSA] = useState<ScopeAuthority>(DEFAULT_SCOPE_AUTHORITY)
  const [claimSA, setClaimSA] = useState<ScopeAuthority>(DEFAULT_SCOPE_AUTHORITY)

  const [attentionOnly, setAttentionOnly] = useState(false)
  const {
    triggers: allTriggers,
    loading,
    error,
    retry,
    replace,
  } = useTriggerList(attentionOnly ? 'any' : undefined)
  const triggers =
    workflowName === undefined
      ? allTriggers
      : allTriggers.filter((t) => t.workflow_name === workflowName)

  const [formMode, setFormMode] = useState<'create' | 'edit' | null>(null)
  // What an edit sends back as it was read: the stored inputs, schedule, webhook and hidden settings, but for the
  // fields of the form.
  const editingStored = useRef<StoredParts>({})
  const [editingTriggerId, setEditingTriggerId] = useState<string | null>(null)
  const [form, setForm] = useState<TriggerForm>(() => defaultForm(workflowName))
  // The type of the trigger being edited as stored: offered too when the form cannot set it up.
  const [storedType, setStoredType] = useState('')
  const typeOptions =
    formMode === 'edit' && storedType !== '' && !TRIGGER_TYPES.includes(storedType)
      ? [...TRIGGER_TYPES, storedType]
      : TRIGGER_TYPES
  const [submitting, setSubmitting] = useState(false)
  // A save is one request at a time: a second click while it is open sends nothing.
  const submittingRef = useRef(false)
  const [formError, setFormError] = useState<string | null>(null)
  // The controller's reason code of the last refused save ('' when none).
  const [formErrorCode, setFormErrorCode] = useState('')

  const [claiming, setClaiming] = useState<TriggerItem | null>(null)
  const [claimVersion, setClaimVersion] = useState('')
  const [claimBusy, setClaimBusy] = useState(false)
  const [claimError, setClaimError] = useState<string | null>(null)
  // The trigger's current pin when the dialog opened with it in the field ('' otherwise).
  const [claimPinned, setClaimPinned] = useState('')
  // A claim is one request at a time: a second click while it is open sends nothing.
  const claimingRef = useRef(false)

  const [confirmRun, setConfirmRun] = useState<TriggerItem | null>(null)
  // The run across tenants of a fire opened in the shared fan-out panel, and a run picked in it.
  const [fanout, setFanout] = useState<{ id: string; workflowName: string } | null>(null)
  const [openRun, setOpenRun] = useState<{ tenant: string; execution: string } | null>(null)
  const [runningId, setRunningId] = useState<string | null>(null)
  const [runResult, setRunResult] = useState<{ ok: boolean; text: string } | null>(null)
  const runningRef = useRef(false)

  /*
   * Prefill of the version field with the workflow's latest stored version when it
   * is published (the console cannot list a workflow's versions). Only the newest
   * request applies, and only to a field the user has not typed in. An answer of
   * "nothing to offer" takes back a value the console prefilled. Closing the form
   * or the dialog bumps the sequence, so a late answer writes nothing.
   */
  const prefillSeq = useRef(0)
  const prefilled = useRef('')
  function prefillVersion(name: string, apply: (version: string | null) => void) {
    const n = name.trim()
    if (n === '') return
    const seq = ++prefillSeq.current
    void latestPublishedVersion(n).then((version) => {
      if (seq === prefillSeq.current) apply(version)
    })
  }
  function cancelPrefill() {
    prefillSeq.current++
  }
  function prefillForm(name: string) {
    prefillVersion(name, (version) => {
      const was = prefilled.current
      prefilled.current = version ?? ''
      setForm((prev) => {
        const untouched = prev.workflowVersion === '' || prev.workflowVersion === was
        if (version === null) {
          return was !== '' && prev.workflowVersion === was ? { ...prev, workflowVersion: '' } : prev
        }
        return untouched ? { ...prev, workflowVersion: version } : prev
      })
    })
  }
  function closeForm() {
    cancelPrefill()
    prefilled.current = ''
    setFormMode(null)
    setEditingTriggerId(null)
    setFormError(null)
    setFormErrorCode('')
  }
  function closeClaim() {
    cancelPrefill()
    setClaiming(null)
  }

  // Escape closes the claim dialog, but not while its request is open.
  useEffect(() => {
    if (claiming === null || claimBusy) return
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        prefillSeq.current++
        setClaiming(null)
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [claiming, claimBusy])

  const [deletingId, setDeletingId] = useState<string | null>(null)
  const [deletingName, setDeletingName] = useState<string>('')
  const [deleting, setDeleting] = useState(false)
  const [deleteError, setDeleteError] = useState<string | null>(null)

  const [togglingId, setTogglingId] = useState<string | null>(null)
  const [toggleError, setToggleError] = useState<string | null>(null)

  function setField<K extends keyof TriggerForm>(key: K, value: TriggerForm[K]) {
    setForm((prev) => ({ ...prev, [key]: value }))
  }

  async function handleSubmit() {
    if (submittingRef.current) return
    setFormErrorCode('')
    setRunResult(null)
    if (!form.name.trim()) {
      setFormError('Trigger name is required')
      return
    }
    if (!form.workflowName.trim()) {
      setFormError('Workflow name is required')
      return
    }
    const isEdit = formMode === 'edit' && editingTriggerId !== null
    const version = form.workflowVersion.trim()
    // Required on create; an edit may leave it empty (the controller keeps the pin).
    const sa = effectiveScopeAuthority(formSA, chooser)
    const problem =
      (!isEdit || version !== '' ? versionProblem(version) : null) ?? scopeAuthorityProblem(formSA, chooser)
    if (problem !== null) {
      setFormError(problem)
      setFormErrorCode('')
      return
    }

    submittingRef.current = true
    setSubmitting(true)
    setFormError(null)

    try {
      const stored = isEdit ? editingStored.current : {}
      const body: Record<string, unknown> = {
        ...stored.hidden,
        name: form.name.trim(),
        type: form.type,
        workflow_name: form.workflowName.trim(),
        description: form.description.trim() || undefined,
      }
      if (form.type !== 'siem') delete body.siem
      if (version !== '') body.workflow_version = version
      addScopeAndAuthority(body, sa.scope, sa.authority)

      // An update replaces the trigger: the stored schedule and webhook go back whole
      // (authentication, allowed IPs, methods, validation, rate limit and a webhook's enabled as
      // stored), with only the fields the form edits; the stored inputs go back unchanged. A new
      // webhook is enabled.
      if (form.type === 'schedule' && form.scheduleExpression.trim()) {
        const cron = form.scheduleExpression.trim()
        // An empty time zone is left out: the controller then reads the schedule in UTC.
        body.schedule = {
          ...stored.schedule,
          enabled: form.scheduleOn,
          cron_expression: cron,
          timezone: form.scheduleTimezone.trim() || undefined,
        }
      }
      if (form.type === 'webhook' && form.webhookPath.trim()) {
        const path = form.webhookPath.trim()
        body.webhook = stored.webhook ? { ...stored.webhook, path } : { path, enabled: true }
      }
      if (stored.variables !== undefined) body.variables = stored.variables

      await saveTrigger(isEdit ? editingTriggerId : null, body)
      closeForm()
      setForm(defaultForm(workflowName))
      retry()
    } catch (cause: unknown) {
      setFormError(errorText(cause, isEdit ? 'Update failed' : 'Create failed'))
      setFormErrorCode(cause instanceof TriggerRequestError ? cause.code : '')
    } finally {
      submittingRef.current = false
      setSubmitting(false)
    }
  }

  function openClaim(trigger: TriggerItem, version = '') {
    const preset = version.trim() || trigger.workflow_version || ''
    setRunResult(null)
    setClaiming(trigger)
    setClaimError(null)
    setClaimVersion(preset)
    setClaimPinned(preset !== '' && preset === trigger.workflow_version ? preset : '')
    // A claim sets its own scope and authority: never the previous owner's.
    setClaimSA(DEFAULT_SCOPE_AUTHORITY)
    if (preset === '' && trigger.workflow_name) {
      prefillVersion(trigger.workflow_name, (v) => {
        if (v !== null) setClaimVersion((prev) => (prev === '' ? v : prev))
      })
    } else {
      cancelPrefill()
    }
  }

  async function handleConfirmClaim() {
    if (claimingRef.current || claiming === null) return
    const sa = effectiveScopeAuthority(claimSA, chooser)
    const problem = versionProblem(claimVersion) ?? scopeAuthorityProblem(claimSA, chooser)
    if (problem !== null) {
      setClaimError(problem)
      return
    }
    const trigger = claiming
    claimingRef.current = true
    setClaimBusy(true)
    setClaimError(null)
    try {
      const answered = await claimTrigger(trigger.id, claimVersion.trim(), sa.scope, sa.authority)
      if (answered !== null && answered.id === trigger.id) replace(answered)
      // The "Needs attention" view reloads so a claimed trigger leaves it.
      if (answered === null || answered.id !== trigger.id || attentionOnly) retry()
      closeClaim()
      if (editingTriggerId === trigger.id) {
        // The caller owns the trigger now: the edit can be saved.
        setFormError(null)
        setFormErrorCode('')
      }
    } catch (cause: unknown) {
      setClaimError(errorText(cause, 'Claim failed'))
    } finally {
      claimingRef.current = false
      setClaimBusy(false)
    }
  }

  // Run now asks first: the owner authorizes the start, not the caller.
  async function handleConfirmRun() {
    if (runningRef.current || confirmRun === null) return
    const trigger = confirmRun
    runningRef.current = true
    setRunningId(trigger.id)
    setRunResult(null)
    try {
      await runTriggerNow(trigger.id)
      setRunResult({ ok: true, text: `Run of ${trigger.name} started.` })
      // Reload so last_fire shows this run.
      retry()
    } catch (cause: unknown) {
      setRunResult({ ok: false, text: errorText(cause, 'Run failed') })
    } finally {
      runningRef.current = false
      setRunningId(null)
      setConfirmRun(null)
    }
  }

  async function handleOpenEdit(id: string) {
    setFormError(null)
    setRunResult(null)
    try {
      const response = await apiFetch(
        `/api/v1/triggers/${encodeURIComponent(id)}`,
      )
      if (!response.ok) {
        throw new Error(`Failed to load trigger — ${response.status}`)
      }
      const trigger = (await response.json()) as Record<string, unknown>
      const sched = trigger.schedule as Record<string, unknown> | null | undefined
      const wh = trigger.webhook as Record<string, unknown> | null | undefined
      editingStored.current = {
        variables: objectOrUndefined(trigger.variables),
        schedule: objectOrUndefined(sched),
        webhook: objectOrUndefined(wh),
        hidden: hiddenFieldsOf(trigger),
      }
      const type = String(trigger.type ?? 'manual')
      setStoredType(type)
      setForm({
        name: String(trigger.name ?? ''),
        type,
        workflowName: String(trigger.workflow_name ?? ''),
        description: String(trigger.description ?? ''),
        scheduleExpression: String(sched?.cron_expression ?? ''),
        scheduleTimezone: String(sched?.timezone ?? ''),
        scheduleOn: sched?.enabled !== false,
        webhookPath: String(wh?.path ?? ''),
        workflowVersion:
          typeof trigger.workflow_version === 'string' ? trigger.workflow_version : '',
      })
      setFormSA(scopeAuthorityOf(trigger))
      setFormErrorCode('')
      setEditingTriggerId(id)
      setFormMode('edit')
    } catch (cause: unknown) {
      setFormError(
        cause instanceof Error && cause.message
          ? cause.message
          : 'Failed to load trigger for editing',
      )
    }
  }

  async function handleConfirmDelete() {
    if (!deletingId) return
    const id = deletingId
    setDeletingId(null)
    setDeleting(true)
    setDeleteError(null)
    setRunResult(null)
    try {
      const response = await apiFetch(
        `/api/v1/triggers/${encodeURIComponent(id)}`,
        { method: 'DELETE' },
      )
      if (!response.ok) {
        const errBody = (await response.json().catch(() => ({}))) as Record<
          string,
          unknown
        >
        throw new Error(
          (errBody?.error as string) || `Delete failed — ${response.status}`,
        )
      }
      retry()
    } catch (cause: unknown) {
      setDeleteError(
        cause instanceof Error && cause.message ? cause.message : 'Delete failed',
      )
    } finally {
      setDeleting(false)
    }
  }

  async function handleToggle(id: string, enable: boolean) {
    setTogglingId(id)
    setToggleError(null)
    setRunResult(null)
    try {
      const action = enable ? 'enable' : 'disable'
      const response = await apiFetch(
        `/api/v1/triggers/${encodeURIComponent(id)}/${action}`,
        { method: 'POST' },
      )
      if (!response.ok) {
        const errBody = (await response.json().catch(() => ({}))) as Record<
          string,
          unknown
        >
        const verb = enable ? 'Enable' : 'Disable'
        const info = parseApiError(response.status, errBody)
        throw new Error(
          info.code === 'TRIGGER_REVOKED'
            ? triggerReasonSentence('TRIGGER_REVOKED')
            : (typeof errBody?.error === 'string' ? errBody.error : info.message) ||
                `${verb} failed — ${response.status}`,
        )
      }
      retry()
    } catch (cause: unknown) {
      const verb = enable ? 'Enable' : 'Disable'
      setToggleError(
        cause instanceof Error && cause.message
          ? cause.message
          : `${verb} failed`,
      )
    } finally {
      setTogglingId(null)
    }
  }

  return (
    <div className="wf-trigger-panel" data-testid="trigger-panel">
      <div className="wf-trigger-header">
        <h3>Triggers</h3>
        <button
          type="button"
          className="wf-btn-secondary"
          onClick={() => {
            if (formMode === 'create') {
              closeForm()
            } else {
              setFormMode('create')
              setEditingTriggerId(null)
              setForm(defaultForm(workflowName))
              setFormSA(DEFAULT_SCOPE_AUTHORITY)
              setFormError(null)
              setFormErrorCode('')
              prefilled.current = ''
              if (workflowName) prefillForm(workflowName)
            }
          }}
          data-testid="toggle-trigger-create-btn"
        >
          {formMode === 'create' ? 'Close' : '+ New trigger'}
        </button>
        <button
          type="button"
          className="wf-btn-secondary"
          style={{ marginLeft: 'auto' }}
          onClick={onClose}
        >
          Close triggers
        </button>
      </div>

      {formMode !== null && (
        <div className="wf-trigger-form" data-testid="trigger-create-form">
          <div className="wf-form-row">
            <div className="wf-form-field">
              <span className="wf-form-label">Name *</span>
              <input
                type="text"
                aria-label="Trigger name"
                placeholder="my-trigger"
                value={form.name}
                onChange={(e) => setField('name', e.target.value)}
                data-testid="trigger-name-input"
              />
            </div>
            <div className="wf-form-field">
              <span className="wf-form-label">Type</span>
              <select
                aria-label="Trigger type"
                value={form.type}
                onChange={(e) => setField('type', e.target.value)}
                data-testid="trigger-type-select"
              >
                {typeOptions.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
            <div className="wf-form-field">
              <span className="wf-form-label">Workflow name *</span>
              <input
                type="text"
                aria-label="Workflow name for trigger"
                placeholder="my-workflow"
                value={form.workflowName}
                onChange={(e) => setField('workflowName', e.target.value)}
                onBlur={(e) => {
                  if (formMode === 'create') prefillForm(e.target.value)
                }}
                data-testid="trigger-workflow-input"
              />
            </div>
            <VersionField
              value={form.workflowVersion}
              onChange={(v) => setField('workflowVersion', v)}
              testId="trigger-version-input"
            />
            <TriggerScopeFields
              value={formSA}
              onChange={setFormSA}
              chooser={chooser}
              rootOnly={rootOnly}
              testPrefix="trigger"
            />
            <div className="wf-form-field">
              <span className="wf-form-label">Description</span>
              <input
                type="text"
                aria-label="Trigger description"
                placeholder="Optional"
                value={form.description}
                onChange={(e) => setField('description', e.target.value)}
                className="wide"
              />
            </div>
            {form.type === 'schedule' && (
              <>
                <div className="wf-form-field">
                  <span className="wf-form-label">Cron expression</span>
                  <input
                    type="text"
                    aria-label="Cron expression"
                    placeholder="0 * * * *"
                    value={form.scheduleExpression}
                    onChange={(e) => setField('scheduleExpression', e.target.value)}
                    data-testid="trigger-schedule-expression-input"
                  />
                </div>
                <div className="wf-form-field">
                  <span className="wf-form-label">Time zone</span>
                  <input
                    type="text"
                    aria-label="Time zone"
                    placeholder="UTC"
                    value={form.scheduleTimezone}
                    onChange={(e) => setField('scheduleTimezone', e.target.value)}
                    data-testid="trigger-schedule-timezone-input"
                  />
                </div>
                <div className="wf-form-field">
                  <label>
                    <input
                      type="checkbox"
                      checked={form.scheduleOn}
                      onChange={(e) => setField('scheduleOn', e.target.checked)}
                      data-testid="trigger-schedule-on"
                    />{' '}
                    Schedule is on (start a run at its times)
                  </label>
                </div>
              </>
            )}
            {form.type === 'webhook' && (
              <div className="wf-form-field">
                <span className="wf-form-label">Webhook path</span>
                <input
                  type="text"
                  aria-label="Webhook path"
                  placeholder="/webhooks/my-trigger"
                  value={form.webhookPath}
                  onChange={(e) => setField('webhookPath', e.target.value)}
                  data-testid="trigger-webhook-path-input"
                />
              </div>
            )}
          </div>
          <div className="wf-form-actions">
            <button
              type="button"
              className="wf-btn"
              disabled={submitting || chooser.loading}
              onClick={handleSubmit}
              data-testid="trigger-create-submit-btn"
            >
              {submitting
                ? formMode === 'edit'
                  ? 'Saving…'
                  : 'Creating…'
                : formMode === 'edit'
                  ? 'Save changes'
                  : 'Create trigger'}
            </button>
            <button
              type="button"
              className="wf-btn-secondary"
              onClick={() => {
                closeForm()
                setForm(defaultForm(workflowName))
              }}
            >
              Cancel
            </button>
            {formError && (
              <span className="wf-form-error" role="alert" data-testid="trigger-create-error">
                {formError}
              </span>
            )}
            {formErrorCode === 'not_owner' && editingTriggerId !== null && (
              <button
                type="button"
                className="wf-btn-sm"
                onClick={() => {
                  const listed = allTriggers.find((t) => t.id === editingTriggerId)
                  openClaim(
                    listed ?? {
                      id: editingTriggerId,
                      name: form.name,
                      type: form.type,
                      status: '',
                      workflow_name: form.workflowName,
                    },
                    form.workflowVersion,
                  )
                }}
                data-testid="trigger-form-claim-btn"
              >
                Claim
              </button>
            )}
          </div>
        </div>
      )}

      {deleteError && (
        <div
          className="wf-form-error"
          role="alert"
          style={{ padding: '8px 14px' }}
          data-testid="trigger-delete-error"
        >
          {deleteError}
        </div>
      )}

      {tenantsError !== null && (
        <div className="wf-form-error" role="alert" style={{ padding: '8px 14px' }} data-testid="trigger-tenants-error">
          The tenants below yours could not be listed, so Runs in does not offer them: {tenantsError}
        </div>
      )}

      {toggleError && (
        <div
          className="wf-form-error"
          role="alert"
          style={{ padding: '8px 14px' }}
          data-testid="trigger-toggle-error"
        >
          {toggleError}
        </div>
      )}

      {formMode === null && formError && (
        <div
          className="wf-form-error"
          role="alert"
          style={{ padding: '8px 14px' }}
          data-testid="trigger-create-error"
        >
          {formError}
        </div>
      )}

      {runResult !== null &&
        (runResult.ok ? (
          <div className="mut" style={{ padding: '8px 14px' }} data-testid="trigger-run-ok">
            {runResult.text}
          </div>
        ) : (
          <div
            className="wf-form-error"
            role="alert"
            style={{ padding: '8px 14px' }}
            data-testid="trigger-run-error"
          >
            {runResult.text}
          </div>
        ))}

      {fanout !== null && (
        <>
          <FanoutPanel
            key={fanout.id}
            fanoutId={fanout.id}
            initial={null}
            tenantLabel={(id) => id}
            onOpenRun={(tenant, execution) => setOpenRun({ tenant, execution })}
            onClose={() => {
              setFanout(null)
              setOpenRun(null)
            }}
          />
          {openRun !== null && (
            <OpenRunNote run={openRun} workflowName={fanout.workflowName} />
          )}
        </>
      )}

      <div className="wf-trigger-filter" role="group" aria-label="Which triggers to list">
        <button
          type="button"
          className="wf-btn-sm"
          aria-pressed={!attentionOnly}
          onClick={() => setAttentionOnly(false)}
          data-testid="trigger-filter-all"
        >
          All
        </button>
        <button
          type="button"
          className="wf-btn-sm"
          aria-pressed={attentionOnly}
          onClick={() => setAttentionOnly(true)}
          data-testid="trigger-filter-attention"
        >
          Needs attention
        </button>
      </div>

      {loading ? (
        <div data-testid="trigger-loading" aria-label="Loading triggers">
          {Array.from({ length: 3 }, (_, i) => (
            <div className="skrow" key={i}>
              <span className="skel" style={{ width: '55%' }} />
              <span className="skel" style={{ width: '30%' }} />
              <span className="skel" style={{ width: '35%' }} />
              <span className="skel" style={{ width: '40%' }} />
            </div>
          ))}
        </div>
      ) : error !== null ? (
        <div className="notice err" role="alert">
          <div className="ic">!</div>
          <h3>Couldn&apos;t load triggers</h3>
          <span className="mono2 detail">{error}</span>
          <button type="button" className="btn" onClick={retry}>
            Retry
          </button>
        </div>
      ) : triggers.length === 0 ? (
        <div className="notice empty" data-testid="trigger-empty">
          <div className="ic">◍</div>
          {attentionOnly ? (
            <h3>No trigger needs attention</h3>
          ) : (
            <>
              <h3>No triggers configured</h3>
              <p>Create a trigger to automate workflow execution.</p>
            </>
          )}
        </div>
      ) : (
        <div className="wf-table-scroll">
          <table className="tbl" data-testid="trigger-table">
            <thead>
              <tr>
                <th className="wf-col-name">Name</th>
                <th>Type</th>
                <th>Workflow</th>
                <th>Version</th>
                <th>Owner</th>
                <th>Runs in</th>
                <th>Runs as</th>
                <th>Status</th>
                <th>Last fire</th>
                <th>Actions</th>
                <th className="c-spacer" aria-hidden="true" />
              </tr>
            </thead>
            <tbody>
              {triggers.map((t) => (
                <TriggerRow
                  key={t.id}
                  trigger={t}
                  isToggling={togglingId === t.id}
                  isRunning={runningId !== null}
                  onClaim={() => openClaim(t)}
                  onOpenRuns={(id) => {
                    setOpenRun(null)
                    setFanout({ id, workflowName: t.workflow_name ?? '' })
                  }}
                  onRun={() => {
                    setRunResult(null)
                    setConfirmRun(t)
                  }}
                  onDelete={(id, name) => {
                    setDeleteError(null)
                    setDeletingId(id)
                    setDeletingName(name)
                  }}
                  onEdit={(id) => {
                    setFormError(null)
                    void handleOpenEdit(id)
                  }}
                  onToggle={(id, enable) => {
                    void handleToggle(id, enable)
                  }}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}

      {deletingId !== null && (
        <div
          className="wf-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="trigger-delete-title"
        >
          <div className="wf-modal">
            <h3 id="trigger-delete-title">Delete trigger?</h3>
            <p>
              This will permanently delete trigger <b>{deletingName}</b>.
            </p>
            <div className="wf-modal-actions">
              <button
                type="button"
                className="wf-btn-secondary"
                disabled={deleting}
                onClick={() => setDeletingId(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="wf-btn-danger"
                disabled={deleting}
                onClick={handleConfirmDelete}
                data-testid="trigger-delete-confirm-btn"
              >
                {deleting ? 'Deleting…' : 'Delete trigger'}
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmRun !== null && (
        <div
          className="wf-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="trigger-run-title"
        >
          <div className="wf-modal">
            <h3 id="trigger-run-title">Run trigger now?</h3>
            <p data-testid="trigger-run-confirm-text">
              Run {confirmRun.name} now? The trigger starts the run, authorized by its owner (
              {confirmRun.owner || 'no owner'}), not by you.
            </p>
            <div className="wf-modal-actions">
              <button
                type="button"
                className="wf-btn-secondary"
                disabled={runningId !== null}
                onClick={() => setConfirmRun(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="wf-btn"
                disabled={runningId !== null}
                onClick={() => {
                  void handleConfirmRun()
                }}
                data-testid="trigger-run-confirm-btn"
              >
                {runningId !== null ? 'Starting…' : 'Run now'}
              </button>
            </div>
          </div>
        </div>
      )}

      {claiming !== null && (
        <div
          className="wf-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="trigger-claim-title"
        >
          <div className="wf-modal">
            <h3 id="trigger-claim-title">
              Claim trigger <span className="nm">{claiming.name}</span>
            </h3>
            <p data-testid="claim-sentence">{CLAIM_SENTENCE}</p>
            <p data-testid="claim-reactivates">{CLAIM_REACTIVATES}</p>
            <p className="mut" data-testid="claim-summary">
              {scopeAuthoritySummary(effectiveScopeAuthority(claimSA, chooser))}
            </p>
            <VersionField value={claimVersion} onChange={setClaimVersion} testId="claim-version-input" />
            {claimPinned !== '' && (
              <p className="mut" data-testid="claim-current-pin">
                Currently pinned: {claimPinned}. Confirming pins the version in the field.
              </p>
            )}
            <TriggerScopeFields
              value={claimSA}
              onChange={setClaimSA}
              chooser={chooser}
              rootOnly={rootOnly}
              testPrefix="claim"
            />
            {claimError !== null && (
              <p className="wf-form-error" role="alert" data-testid="claim-error">
                {claimError}
              </p>
            )}
            <div className="wf-modal-actions">
              <button
                type="button"
                className="wf-btn-secondary"
                disabled={claimBusy}
                onClick={closeClaim}
              >
                Cancel
              </button>
              <button
                type="button"
                className="wf-btn"
                disabled={claimBusy || chooser.loading}
                onClick={() => {
                  void handleConfirmClaim()
                }}
                data-testid="claim-confirm-btn"
              >
                {claimBusy ? 'Claiming…' : 'Claim trigger'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

/* Where to follow a run picked in the fan-out panel: a library script has no Run tab. */
function OpenRunNote({ run, workflowName }: { run: { tenant: string; execution: string }; workflowName: string }) {
  return (
    <p className="mut" style={{ padding: '0 14px 8px' }} data-testid="trigger-open-run-note">
      Run <span className="mono2">{run.execution}</span> in <span className="mono2">{run.tenant}</span>:{' '}
      {workflowName.startsWith('script-run-')
        ? 'look in Run history on the Scripts page, with that tenant chosen. An opened run shows its execution ID.'
        : 'open it from the workflow’s Run tab in that tenant.'}
    </p>
  )
}

/* Where a trigger runs, in words: "This tenant", "All client tenants" or "N tenants". */
function scopeWords(scope: TriggerScope | undefined): string {
  if (scope === undefined) return '—'
  switch (scope.mode) {
    case 'own':
      return 'This tenant'
    case 'clients':
      return 'All client tenants'
    case 'tenants': {
      const n = scope.tenants?.length ?? 0
      return `${n} tenant${n === 1 ? '' : 's'}`
    }
    default:
      return scope.mode
  }
}

/* On whose authority a trigger runs: "owner" or "grant <id>". */
function authorityWords(authority: TriggerAuthority | undefined): string {
  if (authority === undefined) return '—'
  if (authority.kind === 'grant') return `grant ${authority.grant_id ?? ''}`.trim()
  return authority.kind
}

function RunsIn({ scope }: { scope: TriggerScope | undefined }) {
  const ids = scope?.mode === 'tenants' ? (scope.tenants ?? []) : []
  return (
    <span className="mono2" data-testid="trigger-runs-in" title={ids.length > 0 ? ids.join(', ') : undefined}>
      {scopeWords(scope)}
      {ids.length > 0 && ids.length <= 3 && <span data-testid="trigger-runs-in-ids">: {ids.join(', ')}</span>}
    </span>
  )
}

/* The run's execution, or why it did not start, with the refused execution if recorded. */
function FireRunResult({ run }: { run: TriggerFireRun }) {
  const id = run.execution_id !== undefined ? <span className="mono2">{run.execution_id}</span> : null
  if (run.error_reason === undefined) return id
  return (
    <>
      {triggerReasonSentence(run.error_reason)}
      {run.error_detail !== undefined && ` ${run.error_detail}`}
      {id !== null && <> (execution {id})</>}
    </>
  )
}

/* "started", or "<outcome>: <reason sentence>", with the time and any dropped tenants. */
function LastFire({ trigger, onOpenRuns }: { trigger: TriggerItem; onOpenRuns: (fanoutId: string) => void }) {
  const fire = trigger.last_fire
  if (fire === undefined) return <span className="mut">—</span>
  // "started"; any other outcome (refused, failed, or one this console does not know)
  // is the word followed by the reason's sentence.
  const outcome =
    fire.outcome === 'started' || !fire.reason
      ? fire.outcome
      : `${fire.outcome}: ${triggerReasonSentence(fire.reason)}`
  const tone = fire.outcome === 'started' ? 'ok' : fire.outcome === 'refused' || fire.outcome === 'failed' ? 'crit' : 'neutral'
  const dropped = fire.dropped ?? []
  // Why the pinned version did not verify and what to publish first (Issue #6490).
  const why = fire.publication !== undefined && !fire.publication.verifies ? (fire.publication.message ?? '') : ''
  return (
    <div data-testid="trigger-last-fire">
      <span className="mono2">{timeLabel(fire.at)}</span>{' '}
      <span className={`pill ${tone}`}>
        {outcome}
      </span>
      {why !== '' && (
        <div className="mut" data-testid="trigger-last-fire-publication">
          {why}
        </div>
      )}
      {dropped.length > 0 && (
        <div className="mut" data-testid="trigger-last-fire-dropped">
          Not run in:{' '}
          {dropped.map((d, i) => (
            <span key={d.tenant}>
              {i > 0 && '; '}
              <span className="mono2">{d.tenant}</span> ({triggerReasonSentence(d.reason)})
            </span>
          ))}
        </div>
      )}
      {(fire.runs ?? []).length > 0 && (
        <ul className="mut wf-trigger-runs" data-testid="trigger-last-fire-runs">
          {(fire.runs ?? []).map((r) => (
            <li key={r.tenant} data-testid="trigger-last-fire-run">
              <span className="mono2">{r.tenant}</span>:{' '}
              <FireRunResult run={r} />
            </li>
          ))}
        </ul>
      )}
      {fire.fanout_id !== undefined && (
        <button
          type="button"
          className="wf-btn-sm"
          onClick={() => onOpenRuns(fire.fanout_id ?? '')}
          data-testid="trigger-open-runs"
        >
          Open runs
        </button>
      )}
    </div>
  )
}

function TriggerRow({
  trigger,
  isToggling,
  isRunning,
  onClaim,
  onOpenRuns,
  onRun,
  onDelete,
  onEdit,
  onToggle,
}: {
  trigger: TriggerItem
  isToggling: boolean
  isRunning: boolean
  onClaim: () => void
  onOpenRuns: (fanoutId: string) => void
  onRun: () => void
  onDelete: (id: string, name: string) => void
  onEdit: (id: string) => void
  onToggle: (id: string, enable: boolean) => void
}) {
  const canToggle =
    trigger.status === 'active' ||
    trigger.status === 'inactive' ||
    trigger.status === 'paused'
  // A revoked trigger is not enabled again: only a claim resumes it.
  const revoked = trigger.stopped?.reason === 'owner_access_revoked'
  const shouldEnable = trigger.status !== 'active'
  const markers = attentionMarkers(trigger)

  return (
    <tr data-testid="trigger-row">
      <td className="wf-col-name">
        {/* A long name is cut; the title holds all of it. */}
        <span className="nm" title={trigger.name}>
          {trigger.name}
        </span>
      </td>
      <td>
        <span className="mono2">{trigger.type}</span>
      </td>
      <td>
        <span className="mono2">{trigger.workflow_name || '—'}</span>
      </td>
      <td>
        <span className="mono2" data-testid="trigger-version">
          {trigger.workflow_version || '—'}
        </span>
      </td>
      <td>
        {/* An account ID as the controller gives it; the console does not know its own. */}
        <span className="mono2" data-testid="trigger-owner">
          {trigger.owner || '—'}
        </span>
      </td>
      <td>
        <RunsIn scope={trigger.scope} />
      </td>
      <td>
        <span className="mono2" data-testid="trigger-runs-as">
          {authorityWords(trigger.authority)}
        </span>
      </td>
      <td className="wf-trigger-status">
        <div className="wf-trigger-attention">
          <span className={`pill ${triggerStatusTone(trigger.status)}`}>
            <span className="dot" />
            {trigger.status}
          </span>
          {markers.map((m) => (
            <span key={m.key} className={`pill ${m.tone}`} data-testid="trigger-attention">
              {m.text}
            </span>
          ))}
          {publicationNote(trigger.pinned_publication) !== '' && (
            // An enabled trigger whose pinned version does not verify fails with nobody
            // watching: say what to publish before it fires.
            <span
              className="pill warn"
              title={trigger.pinned_publication?.message ?? ''}
              data-testid="trigger-pinned-publication"
            >
              {publicationNote(trigger.pinned_publication)}
            </span>
          )}
        </div>
        {trigger.pinned_publication?.message && !trigger.pinned_publication.verifies && (
          <div className="mut" data-testid="trigger-pinned-publication-message">
            {trigger.pinned_publication.message}
          </div>
        )}
        {trigger.status === 'active' && trigger.schedule?.next_execution !== undefined && (
          <div className="mut" data-testid="trigger-next-run">
            Next run <span className="mono2">{timeLabel(trigger.schedule.next_execution)}</span>
          </div>
        )}
      </td>
      <td className="wf-trigger-fire">
        <LastFire trigger={trigger} onOpenRuns={onOpenRuns} />
      </td>
      <td>
        <button
          type="button"
          className="wf-btn-sm"
          onClick={() => onEdit(trigger.id)}
          data-testid="trigger-edit-btn"
        >
          Edit
        </button>
        <button
          type="button"
          className="wf-btn-sm"
          disabled={isRunning}
          onClick={onRun}
          data-testid="trigger-run-btn"
        >
          Run now
        </button>
        <button
          type="button"
          className="wf-btn-sm"
          onClick={onClaim}
          data-testid="trigger-claim-btn"
        >
          Claim / take over
        </button>
        {canToggle && !(revoked && shouldEnable) && (
          <button
            type="button"
            className="wf-btn-sm"
            disabled={isToggling}
            onClick={() => onToggle(trigger.id, shouldEnable)}
            data-testid="trigger-toggle-btn"
          >
            {shouldEnable ? 'Enable' : 'Disable'}
          </button>
        )}
        <button
          type="button"
          className="wf-btn-sm-danger"
          onClick={() => onDelete(trigger.id, trigger.name)}
          data-testid="trigger-delete-btn"
        >
          Delete
        </button>
      </td>
      <td className="c-spacer" />
    </tr>
  )
}
