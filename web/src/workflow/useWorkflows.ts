// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Workflow fetch and mutation hooks (Story #2731).
 *
 * Endpoints covered:
 *   GET  /api/v1/workflows                                    → useWorkflowList
 *   GET  /api/v1/workflows/{name}/executions                 → useWorkflowExecutions
 *   GET  /api/v1/workflows/{name}/executions/{exec_id}       → useExecutionStatus (polls)
 *   GET  /api/v1/triggers                                     → useTriggerList
 *   POST /api/v1/workflows/validate                          → useValidateWorkflow
 *
 * Security A9.1: workflow name, description, step names, and trigger fields
 * originate from user-supplied content. Every string field is coerced via
 * str(). Callers must render them as text nodes only, never via
 * dangerouslySetInnerHTML.
 *
 * Response shape: workflow endpoints return direct JSON objects (no
 * { data: ... } envelope), matching sendJSON usage in handlers_workflows.go.
 *
 * Polling: handleGetExecution is plain request/response (no SSE). The
 * useExecutionStatus hook uses a fixed EXEC_POLL_INTERVAL ticker and stops
 * when status reaches a terminal value ("completed", "failed", "cancelled").
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import { apiFetch } from '../api/client.ts'
import {
  knownErrorSentence,
  parsePublicationState,
  readApiError,
  type PublicationState,
  type TenantLabeler,
} from './workflowErrors.ts'

// ── Primitive coercers ────────────────────────────────────────────────────────

function str(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function num(value: unknown): number {
  return typeof value === 'number' ? value : 0
}

function bool(value: unknown): boolean {
  return typeof value === 'boolean' ? value : false
}

// ── Types ─────────────────────────────────────────────────────────────────────

export interface SwitchCase {
  label: string
  steps: WorkflowStep[]
}

export interface WorkflowStep {
  id: string
  name: string
  type: string
  config?: Record<string, unknown>
  // Nested block tree fields — used by WorkflowGraph renderer (Story #3037)
  steps?: WorkflowStep[]        // children of sequential/parallel/loop containers
  condition?: string            // expression string for conditional steps
  switch?: SwitchCase[]         // cases for switch steps
  loop?: boolean                // true for for/while/foreach container steps
  fan_out?: boolean
  fan_in?: boolean
  // Step-type blocks authored by the workflow builder (Issue #4615). Durations
  // are integer nanoseconds, as time.Duration marshals in features/workflow.
  approval?: { message: string; approver_permission?: string; timeout: number }
  notify?: { url: string; title: string; message?: string; severity?: string }
  /*
   * Verbatim step JSON as the controller sent it. The typed fields above model
   * only what the renderers need; features/workflow/types.go Step also carries
   * timeout, on_failure, semaphore, lock, barrier, try, error_handling,
   * workflow_call and more. PUT /api/v1/workflows/{id} is a wholesale replace,
   * so any editor that writes a step back MUST start from `raw` and override
   * only the fields it owns — otherwise the save deletes everything unmodeled.
   * Always populated by parseStep; optional only so renderer-side fixtures may
   * omit it.
   */
  raw?: Record<string, unknown>
}

export interface SemanticVersion {
  major: number
  minor: number
  patch: number
  pre_release: string
  build_meta: string
}

export type InputType = 'string' | 'enum' | 'bool'

/* One declared workflow input (features/workflow/inputs.go InputSpec). */
export interface InputSpec {
  name: string
  type: InputType
  required?: boolean
  default?: string | boolean
  options?: string[]
  description?: string
}

export interface WorkflowLastExecution {
  id: string
  status: string
  start_time: string
}

/* The owner's share of a workflow (GET /api/v1/workflows, on the owner's own entry). */
export interface WorkflowShare {
  version: string
  shared_by: string
  shared_at: string
}

/*
 * Which holder and which tenant a workflow call means (Issue #6490). `tenant`
 * is the tenant the call acts in (a tenant below the caller's); `origin` names
 * the holder of the name when more than one tenant holds it. Either is omitted
 * when empty, so a call for an entry without an origin carries no parameter.
 */
export interface WorkflowTarget {
  tenant?: string
  origin?: string
}

/* "?tenant=..&origin=.." (URL-encoded), or "" when the target names neither. */
export function workflowQuery(target: WorkflowTarget | undefined, params: Record<string, string> = {}): string {
  const parts: string[] = []
  for (const [k, v] of Object.entries(params)) parts.push(`${k}=${encodeURIComponent(v)}`)
  if (target?.tenant) parts.push(`tenant=${encodeURIComponent(target.tenant)}`)
  if (target?.origin) parts.push(`origin=${encodeURIComponent(target.origin)}`)
  return parts.length > 0 ? `?${parts.join('&')}` : ''
}

/* The target a list entry stands for: its holder, so a name held twice is never ambiguous. */
export function entryTarget(w: Pick<VersionedWorkflow, 'origin_tenant'>): WorkflowTarget {
  return w.origin_tenant ? { origin: w.origin_tenant } : {}
}

/* Key of a list entry: a name can be listed twice (own and shared), told apart by its holder. */
export function entryKey(w: Pick<VersionedWorkflow, 'name' | 'origin_tenant'>): string {
  return `${w.origin_tenant ?? ''}\u0000${w.name}`
}

/* Who started an execution and on what authority (features/workflow/run_record.go). */
export interface WorkflowRunRecord {
  started_by: { kind: string; id: string }
  authority: string
  version: string
  owner_tenant?: string
  shared: boolean
}

export interface VersionedWorkflow {
  name: string
  description: string
  version: string
  steps: WorkflowStep[]
  variables?: Record<string, unknown>
  inputs?: InputSpec[]
  timeout?: number
  on_failure?: string
  semantic_version: SemanticVersion
  version_tags?: string[]
  deprecated?: boolean
  deprecation_note?: string
  /*
   * The request for automation grants to run this version. It is part of the
   * version's content, so every save that rebuilds the workflow must send it back.
   */
  preapproved_for_automation?: boolean
  /* List summary fields (Issue #4614); zero/null when the server omits them. */
  trigger_count: number
  enabled_trigger_count: number
  last_execution: WorkflowLastExecution | null
  /* Holder tenant of this entry; set on inherited entries and on a name held twice. */
  origin_tenant?: string
  /* True when an ancestor holds the entry. */
  inherited: boolean
  /* The version an ancestor shares (the entry is pinned to it). */
  shared_version?: string
  /* A workflow an ancestor shares: pinned, not editable here. */
  read_only: boolean
  /* Set on the owner's own entry while it shares a version with the tenants below. */
  shared?: WorkflowShare
  /*
   * Whether the entry's publication verifies now, its bound called versions
   * included, and if not why (Issue #6490). Absent for an unpublished version and
   * for an entry an ancestor shares.
   */
  publication_state?: PublicationState
  /*
   * Verbatim workflow JSON as the controller sent it — same contract as
   * WorkflowStep.raw. Editors consult it to detect stored fields that
   * CreateWorkflowRequest cannot carry back (on_failure, error_workflows,
   * version_tags, deprecated, deprecation_note, changelog). Always populated
   * by parseVersionedWorkflow.
   */
  raw?: Record<string, unknown>
}

export interface WorkflowExecution {
  id: string
  workflow_name: string
  status: string
  start_time: string
  end_time?: string
  current_step?: string
  step_results?: Record<string, unknown>
  variables?: Record<string, unknown>
  error?: string
  /* The tenant the execution ran in. */
  tenant_id?: string
  run_record?: WorkflowRunRecord
}

export interface TriggerItem {
  id: string
  name: string
  description?: string
  type: string
  status: string
  tenant_id?: string
  workflow_name?: string
  created_at?: string
  updated_at?: string
  /* next_execution is absent when the schedule is not due again (the trigger is not active, for example). */
  schedule?: { cron_expression: string; next_execution?: string }
  webhook?: { path: string }
  /*
   * Ownership and pinning (Issue #6490). Every field is absent on a controller that
   * predates them, so the list renders as before.
   */
  /** Account ID of the person who set the trigger up; absent or empty = unknown. */
  owner?: string
  /** The published version the trigger always runs (MAJOR.MINOR.PATCH); absent = not pinned. */
  workflow_version?: string
  /** owner (default) or grant; grant_tenant is the grant's tenant, added by the controller. */
  authority?: TriggerAuthority
  /** own (default), tenants (a list, at most 200) or clients (the direct client tenants at each fire). */
  scope?: TriggerScope
  authorized_by?: string
  authorized_at?: string
  /** Any of owner_unknown, not_pinned, stopped, schedule_off, cannot_run. */
  attention?: string[]
  /**
   * Why the controller could not set the trigger up to fire (status error); on an active
   * trigger, why error_handling stopped its schedule, why a fire finds no version to run
   * (attention then has cannot_run), or both.
   */
  status_reason?: string
  /** Set when the controller stopped the trigger; reason is a fire-time code. */
  stopped?: { reason: string; at: string; by?: string }
  last_fire?: TriggerLastFire
  /** The publication state of an enabled trigger's pinned version (Issue #6490). */
  pinned_publication?: PublicationState
}

/** One tenant of a fire: its execution, or why it did not start. */
export interface TriggerFireRun {
  tenant: string
  /** The started run, or the refused one the controller recorded. */
  execution_id?: string
  error_reason?: string
  /** The controller's sentence for a refused step or refused inputs. */
  error_detail?: string
}

export interface TriggerLastFire {
  at: string
  outcome: string
  reason?: string
  targets?: string[]
  dropped?: { tenant: string; reason: string }[]
  execution_ids?: string[]
  /** Set when the fire started a run across tenants (GET /api/v1/workflows/fanouts/{id}). */
  fanout_id?: string
  since?: string
  /** One entry per tenant of the fire. */
  runs?: TriggerFireRun[]
  /** Why the pinned version did not verify and what to publish first, on a refused fire. */
  publication?: PublicationState
}

export interface TriggerScope {
  mode: string
  tenants?: string[]
}

export interface TriggerAuthority {
  kind: string
  grant_id?: string
  grant_tenant?: string
}

// ── Parse helpers ─────────────────────────────────────────────────────────────

function parseSwitchCase(value: unknown): SwitchCase | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  return {
    label: str(r.label),
    steps: Array.isArray(r.steps)
      ? r.steps.flatMap((s) => { const p = parseStep(s); return p ? [p] : [] })
      : [],
  }
}

function parseStep(value: unknown): WorkflowStep | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const step: WorkflowStep = {
    id: str(r.id),
    name: str(r.name),
    type: str(r.type),
    config:
      typeof r.config === 'object' && r.config !== null
        ? (r.config as Record<string, unknown>)
        : {},
    raw: { ...r },
  }
  if (Array.isArray(r.steps)) {
    step.steps = r.steps.flatMap((s) => { const p = parseStep(s); return p ? [p] : [] })
  }
  if (r.condition !== undefined) step.condition = str(r.condition)
  if (Array.isArray(r.switch)) {
    step.switch = r.switch.flatMap((c) => { const p = parseSwitchCase(c); return p ? [p] : [] })
  }
  if (r.loop !== undefined) step.loop = bool(r.loop)
  if (r.fan_out !== undefined) step.fan_out = bool(r.fan_out)
  if (r.fan_in !== undefined) step.fan_in = bool(r.fan_in)
  if (typeof r.approval === 'object' && r.approval !== null) {
    const a = r.approval as Record<string, unknown>
    step.approval = {
      message: str(a.message),
      approver_permission: a.approver_permission !== undefined ? str(a.approver_permission) : undefined,
      timeout: num(a.timeout),
    }
  }
  if (typeof r.notify === 'object' && r.notify !== null) {
    const n = r.notify as Record<string, unknown>
    step.notify = {
      url: str(n.url),
      title: str(n.title),
      message: n.message !== undefined ? str(n.message) : undefined,
      severity: n.severity !== undefined ? str(n.severity) : undefined,
    }
  }
  return step
}

function parseSemanticVersion(value: unknown): SemanticVersion {
  if (typeof value !== 'object' || value === null) {
    return { major: 0, minor: 0, patch: 0, pre_release: '', build_meta: '' }
  }
  const r = value as Record<string, unknown>
  return {
    major: num(r.major),
    minor: num(r.minor),
    patch: num(r.patch),
    pre_release: str(r.pre_release),
    build_meta: str(r.build_meta),
  }
}

function parseInputSpec(value: unknown): InputSpec | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const name = str(r.name)
  if (!name) return null
  const type: InputType = r.type === 'enum' || r.type === 'bool' ? r.type : 'string'
  const spec: InputSpec = { name, type }
  if (r.required === true) spec.required = true
  if (typeof r.default === 'string' || typeof r.default === 'boolean') spec.default = r.default
  if (Array.isArray(r.options)) {
    spec.options = r.options.filter((o): o is string => typeof o === 'string')
  }
  if (r.description !== undefined) spec.description = str(r.description)
  return spec
}

function parseLastExecution(value: unknown): WorkflowLastExecution | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const status = str(r.status)
  if (!status) return null
  return { id: str(r.id), status, start_time: str(r.start_time) }
}

export function parseWorkflowShare(value: unknown): WorkflowShare | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const version = str(r.version)
  if (!version) return null
  return { version, shared_by: str(r.shared_by), shared_at: str(r.shared_at) }
}

export function parseRunRecord(value: unknown): WorkflowRunRecord | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  if (typeof r.started_by !== 'object' || r.started_by === null) return null
  const by = r.started_by as Record<string, unknown>
  const kind = str(by.kind)
  if (!kind) return null
  return {
    started_by: { kind, id: str(by.id) },
    authority: str(r.authority),
    version: str(r.version),
    owner_tenant: r.owner_tenant !== undefined && str(r.owner_tenant) !== '' ? str(r.owner_tenant) : undefined,
    shared: r.shared === true,
  }
}

export function parseVersionedWorkflow(value: unknown): VersionedWorkflow | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const name = str(r.name)
  if (!name) return null
  return {
    name,
    description: str(r.description),
    version: str(r.version),
    steps: Array.isArray(r.steps)
      ? r.steps.flatMap((s) => {
          const p = parseStep(s)
          return p ? [p] : []
        })
      : [],
    variables:
      typeof r.variables === 'object' && r.variables !== null
        ? (r.variables as Record<string, unknown>)
        : undefined,
    inputs: Array.isArray(r.inputs)
      ? r.inputs.flatMap((i) => {
          const p = parseInputSpec(i)
          return p ? [p] : []
        })
      : undefined,
    timeout: typeof r.timeout === 'number' ? r.timeout : undefined,
    on_failure: r.on_failure !== undefined ? str(r.on_failure) : undefined,
    semantic_version: parseSemanticVersion(r.semantic_version),
    version_tags: Array.isArray(r.version_tags)
      ? r.version_tags.filter((t): t is string => typeof t === 'string')
      : undefined,
    deprecated: r.deprecated !== undefined ? bool(r.deprecated) : undefined,
    deprecation_note:
      r.deprecation_note !== undefined ? str(r.deprecation_note) : undefined,
    preapproved_for_automation:
      r.preapproved_for_automation !== undefined ? bool(r.preapproved_for_automation) : undefined,
    trigger_count: num(r.trigger_count),
    enabled_trigger_count: num(r.enabled_trigger_count),
    last_execution: parseLastExecution(r.last_execution),
    origin_tenant: str(r.origin_tenant) !== '' ? str(r.origin_tenant) : undefined,
    inherited: r.inherited === true,
    shared_version: str(r.shared_version) !== '' ? str(r.shared_version) : undefined,
    read_only: r.read_only === true,
    shared: parseWorkflowShare(r.shared) ?? undefined,
    publication_state: parsePublicationState(r.publication_state) ?? undefined,
    raw: { ...r },
  }
}

export function parseWorkflowList(data: unknown): VersionedWorkflow[] {
  if (!Array.isArray(data)) throw new Error('unexpected response shape')
  const list: VersionedWorkflow[] = []
  for (const item of data) {
    const w = parseVersionedWorkflow(item)
    if (w !== null) list.push(w)
  }
  return list
}

export function parseWorkflowExecution(value: unknown): WorkflowExecution | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const id = str(r.id)
  if (!id) return null
  return {
    id,
    workflow_name: str(r.workflow_name),
    status: str(r.status),
    start_time: str(r.start_time),
    end_time: r.end_time !== undefined ? str(r.end_time) : undefined,
    current_step:
      r.current_step !== undefined ? str(r.current_step) : undefined,
    step_results:
      typeof r.step_results === 'object' && r.step_results !== null
        ? (r.step_results as Record<string, unknown>)
        : undefined,
    variables:
      typeof r.variables === 'object' && r.variables !== null
        ? (r.variables as Record<string, unknown>)
        : undefined,
    error: r.error !== undefined ? str(r.error) : undefined,
    tenant_id: r.tenant_id !== undefined && str(r.tenant_id) !== '' ? str(r.tenant_id) : undefined,
    run_record: parseRunRecord(r.run_record) ?? undefined,
  }
}

export function parseExecutionList(data: unknown): WorkflowExecution[] {
  if (!Array.isArray(data)) throw new Error('unexpected response shape')
  const list: WorkflowExecution[] = []
  for (const item of data) {
    const e = parseWorkflowExecution(item)
    if (e !== null) list.push(e)
  }
  return list
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []
}

function obj(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

function parseLastFire(value: unknown): TriggerLastFire | null {
  const r = obj(value)
  if (r === null || str(r.at) === '' || str(r.outcome) === '') return null
  const fire: TriggerLastFire = { at: str(r.at), outcome: str(r.outcome) }
  if (str(r.reason) !== '') fire.reason = str(r.reason)
  if (Array.isArray(r.targets)) fire.targets = strings(r.targets)
  if (Array.isArray(r.dropped)) {
    fire.dropped = r.dropped.flatMap((d) => {
      const e = obj(d)
      return e !== null && str(e.tenant) !== '' ? [{ tenant: str(e.tenant), reason: str(e.reason) }] : []
    })
  }
  if (Array.isArray(r.execution_ids)) fire.execution_ids = strings(r.execution_ids)
  if (str(r.fanout_id) !== '') fire.fanout_id = str(r.fanout_id)
  if (str(r.since) !== '') fire.since = str(r.since)
  if (Array.isArray(r.runs)) {
    fire.runs = r.runs.flatMap((x) => {
      const e = obj(x)
      if (e === null || str(e.tenant) === '') return []
      const run: TriggerFireRun = { tenant: str(e.tenant) }
      if (str(e.execution_id) !== '') run.execution_id = str(e.execution_id)
      if (str(e.error_reason) !== '') run.error_reason = str(e.error_reason)
      if (str(e.error_detail) !== '') run.error_detail = str(e.error_detail)
      return [run]
    })
  }
  const publication = parsePublicationState(r.publication)
  if (publication !== null) fire.publication = publication
  return fire
}

/* Adds the ownership fields (Issue #6490) the controller sent; absent ones stay absent. */
function addTriggerOwnership(t: TriggerItem, r: Record<string, unknown>): TriggerItem {
  if (typeof r.owner === 'string') t.owner = r.owner
  if (str(r.workflow_version) !== '') t.workflow_version = str(r.workflow_version)
  const authority = obj(r.authority)
  if (authority !== null && str(authority.kind) !== '') {
    t.authority = { kind: str(authority.kind) }
    if (str(authority.grant_id) !== '') t.authority.grant_id = str(authority.grant_id)
    if (str(authority.grant_tenant) !== '') t.authority.grant_tenant = str(authority.grant_tenant)
  }
  const scope = obj(r.scope)
  if (scope !== null && str(scope.mode) !== '') {
    t.scope = { mode: str(scope.mode) }
    if (Array.isArray(scope.tenants)) t.scope.tenants = strings(scope.tenants)
  }
  if (str(r.authorized_by) !== '') t.authorized_by = str(r.authorized_by)
  if (str(r.authorized_at) !== '') t.authorized_at = str(r.authorized_at)
  if (Array.isArray(r.attention)) t.attention = strings(r.attention)
  if (str(r.status_reason) !== '') t.status_reason = str(r.status_reason)
  const stopped = obj(r.stopped)
  if (stopped !== null) {
    t.stopped = { reason: str(stopped.reason), at: str(stopped.at) }
    if (str(stopped.by) !== '') t.stopped.by = str(stopped.by)
  }
  const lastFire = parseLastFire(r.last_fire)
  if (lastFire !== null) t.last_fire = lastFire
  const pinned = parsePublicationState(r.pinned_publication)
  if (pinned !== null) t.pinned_publication = pinned
  return t
}

function parseTriggerSchedule(value: unknown): TriggerItem['schedule'] {
  const r = obj(value)
  if (r === null) return undefined
  const next = str(r.next_execution)
  return { cron_expression: str(r.cron_expression), ...(next !== '' ? { next_execution: next } : {}) }
}

export function parseTriggerItem(value: unknown): TriggerItem | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const id = str(r.id)
  if (!id) return null
  return addTriggerOwnership({
    id,
    name: str(r.name),
    description: r.description !== undefined ? str(r.description) : undefined,
    type: str(r.type),
    status: str(r.status),
    tenant_id:
      r.tenant_id !== undefined ? str(r.tenant_id) : undefined,
    workflow_name:
      r.workflow_name !== undefined ? str(r.workflow_name) : undefined,
    created_at:
      r.created_at !== undefined ? str(r.created_at) : undefined,
    updated_at:
      r.updated_at !== undefined ? str(r.updated_at) : undefined,
    schedule: parseTriggerSchedule(r.schedule),
    webhook:
      typeof r.webhook === 'object' && r.webhook !== null
        ? { path: str((r.webhook as Record<string, unknown>).path) }
        : undefined,
  }, r)
}

export function parseTriggerList(data: unknown): TriggerItem[] {
  if (!Array.isArray(data)) throw new Error('unexpected response shape')
  const list: TriggerItem[] = []
  for (const item of data) {
    const t = parseTriggerItem(item)
    if (t !== null) list.push(t)
  }
  return list
}

// ── Generic fetch outcome ─────────────────────────────────────────────────────

interface FetchOutcome<T> {
  key: string
  data?: T
  error?: string
  fetchedAtMs: number
}

// ── useWorkflowList ───────────────────────────────────────────────────────────

export interface UseWorkflowListResult {
  workflows: VersionedWorkflow[]
  loading: boolean
  error: string | null
  fetchedAtMs: number
  retry: () => void
}

export function useWorkflowList(): UseWorkflowListResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome<VersionedWorkflow[]> | null>(null)
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const key = `workflows:${attempt}`

  useEffect(() => {
    let cancelled = false
    apiFetch('/api/v1/workflows')
      .then(async (response) => {
        if (!response.ok)
          throw new Error(`GET /api/v1/workflows — ${response.status}`)
        const body: unknown = await response.json()
        const parsed = parseWorkflowList(
          (body as Record<string, unknown> | null)?.workflows,
        )
        if (cancelled) return
        setOutcome({ key, data: parsed, fetchedAtMs: Date.now() })
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setOutcome({
          key,
          error:
            cause instanceof Error && cause.message
              ? cause.message
              : 'GET /api/v1/workflows — request failed',
          fetchedAtMs: Date.now(),
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, attempt])

  const current = outcome?.key === key ? outcome : null
  return {
    workflows: current?.data ?? [],
    loading: current === null,
    error: current?.error ?? null,
    fetchedAtMs: current?.fetchedAtMs ?? 0,
    retry,
  }
}

// ── useWorkflowExecutions ─────────────────────────────────────────────────────

export interface UseWorkflowExecutionsResult {
  executions: WorkflowExecution[]
  loading: boolean
  error: string | null
  retry: () => void
}

export function useWorkflowExecutions(
  name: string | null,
  target?: WorkflowTarget,
  label?: TenantLabeler,
): UseWorkflowExecutionsResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome<WorkflowExecution[]> | null>(
    null,
  )
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const tenant = target?.tenant ?? ''
  const origin = target?.origin ?? ''
  const key = `workflow-executions:${name ?? ''}:${tenant}:${origin}:${attempt}`
  // Only the wording of an error reads it; a new function identity must not refetch.
  const labelRef = useRef(label)
  useEffect(() => {
    labelRef.current = label
  })

  useEffect(() => {
    if (!name) return
    let cancelled = false
    const path = `/api/v1/workflows/${encodeURIComponent(name)}/executions${workflowQuery({ tenant, origin })}`
    apiFetch(path)
      .then(async (response) => {
        if (!response.ok) {
          const info = await readApiError(response)
          throw new Error(
            knownErrorSentence(info, 'target', labelRef.current) ??
              `GET /api/v1/workflows/${name}/executions — ${response.status}`,
          )
        }
        const body: unknown = await response.json()
        const parsed = parseExecutionList(
          (body as Record<string, unknown> | null)?.executions,
        )
        if (cancelled) return
        setOutcome({ key, data: parsed, fetchedAtMs: Date.now() })
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setOutcome({
          key,
          error:
            cause instanceof Error && cause.message
              ? cause.message
              : `GET /api/v1/workflows/${name}/executions — request failed`,
          fetchedAtMs: Date.now(),
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, name, tenant, origin, attempt])

  const current = outcome?.key === key ? outcome : null
  return {
    executions: current?.data ?? [],
    loading: name !== null && current === null,
    error: current?.error ?? null,
    retry,
  }
}

// ── useExecutionStatus (polls until terminal) ─────────────────────────────────

export const EXEC_POLL_INTERVAL = 3000
const EXEC_TERMINAL = new Set(['completed', 'failed', 'cancelled'])

export interface UseExecutionStatusResult {
  execution: WorkflowExecution | null
  loading: boolean
  error: string | null
}

export function useExecutionStatus(
  name: string | null,
  execId: string | null,
  target?: WorkflowTarget,
  label?: TenantLabeler,
): UseExecutionStatusResult {
  const [outcome, setOutcome] = useState<FetchOutcome<WorkflowExecution> | null>(
    null,
  )
  const [pollTick, setPollTick] = useState(0)
  const tenant = target?.tenant ?? ''
  const origin = target?.origin ?? ''
  const key = `exec-status:${name ?? ''}:${execId ?? ''}:${tenant}:${origin}:${pollTick}`
  const labelRef = useRef(label)
  useEffect(() => {
    labelRef.current = label
  })

  const current = outcome?.key === key ? outcome : null
  const isTerminal =
    current?.data !== undefined && EXEC_TERMINAL.has(current.data.status)

  // Polling ticker — fires every EXEC_POLL_INTERVAL while execution is non-terminal
  useEffect(() => {
    if (!name || !execId || isTerminal) return
    const timer = setInterval(
      () => setPollTick((n) => n + 1),
      EXEC_POLL_INTERVAL,
    )
    return () => clearInterval(timer)
  }, [name, execId, isTerminal])

  // Fetch on name/execId change or poll tick
  useEffect(() => {
    if (!name || !execId) return
    let cancelled = false
    apiFetch(
      `/api/v1/workflows/${encodeURIComponent(name)}/executions/${encodeURIComponent(execId)}${workflowQuery({ tenant, origin })}`,
    )
      .then(async (response) => {
        if (!response.ok) {
          const info = await readApiError(response)
          throw new Error(
            knownErrorSentence(info, 'target', labelRef.current) ??
              `GET /api/v1/workflows/${name}/executions/${execId} — ${response.status}`,
          )
        }
        const body: unknown = await response.json()
        const parsed = parseWorkflowExecution(body)
        if (cancelled) return
        if (parsed !== null) {
          setOutcome({ key, data: parsed, fetchedAtMs: Date.now() })
        }
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setOutcome({
          key,
          error:
            cause instanceof Error && cause.message
              ? cause.message
              : 'request failed',
          fetchedAtMs: Date.now(),
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, name, execId, tenant, origin, pollTick])

  return {
    execution: name && execId ? (current?.data ?? null) : null,
    loading: name !== null && execId !== null && current === null,
    error: name && execId ? (current?.error ?? null) : null,
  }
}

// ── useValidateWorkflow (server dry-run, Issue #4616) ────────────────────────

export interface ValidationIssue {
  path: string
  step_name?: string
  message: string
}

export interface ValidationResult {
  valid: boolean
  issues: ValidationIssue[]
}

export function parseValidationResult(value: unknown): ValidationResult | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  if (typeof r.valid !== 'boolean') return null
  const issues: ValidationIssue[] = []
  if (Array.isArray(r.issues)) {
    for (const item of r.issues) {
      if (typeof item !== 'object' || item === null) continue
      const i = item as Record<string, unknown>
      issues.push({
        path: str(i.path),
        step_name: i.step_name !== undefined ? str(i.step_name) : undefined,
        message: str(i.message),
      })
    }
  }
  return { valid: r.valid && issues.length === 0, issues }
}

export interface UseValidateWorkflowResult {
  validate: (body: Record<string, unknown>) => Promise<void>
  result: ValidationResult | null
  validating: boolean
  error: string | null
  reset: () => void
}

export function useValidateWorkflow(): UseValidateWorkflowResult {
  const [result, setResult] = useState<ValidationResult | null>(null)
  const [validating, setValidating] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const reset = useCallback(() => {
    setResult(null)
    setError(null)
  }, [])

  const validate = useCallback(async (body: Record<string, unknown>) => {
    setValidating(true)
    setError(null)
    setResult(null)
    try {
      const response = await apiFetch('/api/v1/workflows/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      if (!response.ok) {
        const errBody = (await response.json().catch(() => ({}))) as Record<string, unknown>
        throw new Error(
          str(errBody.error) || `Validate failed — ${response.status}`,
        )
      }
      const parsed = parseValidationResult(await response.json())
      if (parsed === null) throw new Error('Validate failed — unexpected response shape')
      setResult(parsed)
    } catch (cause: unknown) {
      setError(cause instanceof Error && cause.message ? cause.message : 'Validate failed')
    } finally {
      setValidating(false)
    }
  }, [])

  return { validate, result, validating, error, reset }
}

// ── useTriggerList ────────────────────────────────────────────────────────────

export interface UseTriggerListResult {
  triggers: TriggerItem[]
  loading: boolean
  error: string | null
  retry: () => void
  /** Puts a trigger the controller answered (a claim) in place of the listed row with its ID. */
  replace: (trigger: TriggerItem) => void
}

/*
 * attention: 'any' (or one marker) lists only the triggers that need attention
 * (GET /api/v1/triggers?attention=...); undefined lists all of them.
 */
export function useTriggerList(attention?: string): UseTriggerListResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome<TriggerItem[]> | null>(null)
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const filter = attention ?? ''
  const key = `triggers:${filter}:${attempt}`
  const replace = useCallback((trigger: TriggerItem) => {
    setOutcome((prev) =>
      prev?.data === undefined
        ? prev
        : { ...prev, data: prev.data.map((t) => (t.id === trigger.id ? trigger : t)) },
    )
  }, [])

  useEffect(() => {
    let cancelled = false
    apiFetch(filter === '' ? '/api/v1/triggers' : `/api/v1/triggers?attention=${encodeURIComponent(filter)}`)
      .then(async (response) => {
        if (!response.ok)
          throw new Error(`GET /api/v1/triggers — ${response.status}`)
        const body: unknown = await response.json()
        // The controller answers in no fixed order: sorted, a row keeps its place when the list is read again.
        const parsed = parseTriggerList(
          (body as Record<string, unknown> | null)?.triggers,
        ).sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id))
        if (cancelled) return
        setOutcome({ key, data: parsed, fetchedAtMs: Date.now() })
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setOutcome({
          key,
          error:
            cause instanceof Error && cause.message
              ? cause.message
              : 'GET /api/v1/triggers — request failed',
          fetchedAtMs: Date.now(),
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, filter, attempt])

  const current = outcome?.key === key ? outcome : null
  return {
    triggers: current?.data ?? [],
    loading: current === null,
    error: current?.error ?? null,
    retry,
    replace,
  }
}
