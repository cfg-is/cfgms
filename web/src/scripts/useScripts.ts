// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Scripts, runs, and jobs fetch/mutation hooks (Issue #2988).
 *
 * Endpoints covered:
 *   GET  /api/v1/scripts                        → useScriptList
 *   GET  /api/v1/runs                           → useRunList
 *   GET  /api/v1/runs/{run_id}                  → useRunStatus (polls)
 *   GET  /api/v1/runs/{run_id}/jobs             → useRunJobs (polls while run is non-terminal)
 *   GET  /api/v1/jobs                           → useJobList
 *   GET  /api/v1/jobs/{id}                      → useBatchJob (polls while pending or running)
 *   POST /api/v1/jobs/{id}/pause|resume|cancel  → controlBatchJob
 *   DELETE /api/v1/runs/{run_id}                → cancelRun
 *
 * Security A9.1: script names, params, run/job output, and status strings are
 * untrusted-origin data. Every string field is coerced via str(). Callers must
 * render them as JSX text nodes only, never dangerouslySetInnerHTML.
 *
 * Response envelope: all endpoints use writeSuccessResponse → { data: ..., timestamp: ... }.
 *
 * Polling: useRunStatus and useRunJobs schedule the next request
 * RUN_POLL_INTERVAL after the previous one answered or failed, so an answer
 * slower than the interval is used and at most one request per hook is in
 * flight. They stop when the run reaches a terminal state ("completed",
 * "failed", "cancelled"). While a poll is in flight, and after a failed poll,
 * they keep returning the last data of the same run. useRunJobs fetches once
 * more when the run turns terminal.
 */
import { useCallback, useEffect, useState } from 'react'
import { apiFetch } from '../api/client.ts'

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

export interface ScriptVersion {
  major: number
  minor: number
  patch: number
  prerelease: string
  build_meta: string
}

export interface ScriptParameter {
  name: string
  description: string
  type: string
  required: boolean
  default?: unknown
  allowed_values?: string[]
  dna_path?: string
}

export interface ScriptMetadata {
  id: string
  name: string
  description: string
  version: ScriptVersion | null
  author: string
  tags: string[]
  category: string
  platform: string[]
  shell: string
  parameters: ScriptParameter[]
  created_at: string
  updated_at: string
  idempotent: boolean
}

export interface RunRecord {
  run_id: string
  tenant_id: string
  created_by: string
  created_at: string
  status: string
  script_ref: string
  shell: string
  job_count: number
  completed_jobs: number
  failed_jobs: number
  script_version: string
  script_hash: string
  script_version_requested: string
}

export interface JobRecord {
  job_id: string
  run_id: string
  device_id: string
  execution_id: string
  status: string
  created_at: string
  completed_at: string
  output: string
  stderr: string
  exit_code: number | null
  result_detail: string
  script_version: string
  script_hash: string
}

export interface BatchJob {
  id: string
  tenant_id: string
  selector: string
  status: string
  targets: string[]
  created_at: string
  updated_at: string
  initiated_by: string
  steps: BatchStep[]
  pause_reason: string
  control_actions: BatchControlAction[]
}

export interface BatchControlAction {
  action: string
  actor: string
  at: string
}

export interface BatchStep {
  index: number
  steward_ids: string[]
  status: string
  started_at: string
  completed_at: string
  failed_ids: string[]
  rollback_job_id: string
}

// ── Parse helpers ─────────────────────────────────────────────────────────────

/**
 * Canonical display/request form of a script version: major.minor.patch with
 * an optional -prerelease, never build metadata. Null when there is no version.
 */
export function formatScriptVersion(v: ScriptVersion | null): string | null {
  if (!v) return null
  return `${v.major}.${v.minor}.${v.patch}${v.prerelease ? `-${v.prerelease}` : ''}`
}

function parseScriptVersion(value: unknown): ScriptVersion | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  return {
    major: num(r.major),
    minor: num(r.minor),
    patch: num(r.patch),
    prerelease: str(r.prerelease),
    build_meta: str(r.build_meta),
  }
}

function parseScriptParameter(value: unknown): ScriptParameter | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const name = str(r.name)
  if (!name) return null
  return {
    name,
    description: str(r.description),
    type: str(r.type),
    required: bool(r.required),
    default: r.default !== undefined ? r.default : undefined,
    allowed_values: Array.isArray(r.allowed_values)
      ? r.allowed_values.filter((v): v is string => typeof v === 'string')
      : undefined,
    dna_path: r.dna_path !== undefined ? str(r.dna_path) : undefined,
  }
}

export function parseScriptMetadata(value: unknown): ScriptMetadata | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const id = str(r.id)
  if (!id) return null
  return {
    id,
    name: str(r.name),
    description: str(r.description),
    version: parseScriptVersion(r.version),
    author: str(r.author),
    tags: Array.isArray(r.tags)
      ? r.tags.filter((t): t is string => typeof t === 'string')
      : [],
    category: str(r.category),
    platform: Array.isArray(r.platform)
      ? r.platform.filter((p): p is string => typeof p === 'string')
      : [],
    shell: str(r.shell),
    parameters: Array.isArray(r.parameters)
      ? r.parameters.flatMap((p) => {
          const parsed = parseScriptParameter(p)
          return parsed ? [parsed] : []
        })
      : [],
    created_at: str(r.created_at),
    updated_at: str(r.updated_at),
    idempotent: bool(r.idempotent),
  }
}

export function parseScriptList(data: unknown): ScriptMetadata[] {
  if (!Array.isArray(data)) throw new Error('unexpected response shape')
  const list: ScriptMetadata[] = []
  for (const item of data) {
    const s = parseScriptMetadata(item)
    if (s !== null) list.push(s)
  }
  return list
}

export function parseRunRecord(value: unknown): RunRecord | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const run_id = str(r.run_id)
  if (!run_id) return null
  return {
    run_id,
    tenant_id: str(r.tenant_id),
    created_by: str(r.created_by),
    created_at: str(r.created_at),
    status: str(r.status),
    script_ref: str(r.script_ref),
    shell: str(r.shell),
    job_count: num(r.job_count),
    completed_jobs: num(r.completed_jobs),
    failed_jobs: num(r.failed_jobs),
    script_version: str(r.script_version),
    script_hash: str(r.script_hash),
    script_version_requested: str(r.script_version_requested),
  }
}

export function parseRunList(data: unknown): RunRecord[] {
  if (!Array.isArray(data)) throw new Error('unexpected response shape')
  const list: RunRecord[] = []
  for (const item of data) {
    const r = parseRunRecord(item)
    if (r !== null) list.push(r)
  }
  return list
}

// The job statuses for which the controller has recorded a result. Only then
// does exit_code mean anything; the controller omits the key when it is 0, so
// a missing key reads as 0 for these statuses and as "no exit code" otherwise.
export const JOB_RESULT_STATUSES = new Set(['completed', 'failed'])

export function parseJobRecord(value: unknown): JobRecord | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const job_id = str(r.job_id)
  if (!job_id) return null
  const status = str(r.status)
  return {
    job_id,
    run_id: str(r.run_id),
    device_id: str(r.device_id),
    execution_id: str(r.execution_id),
    status,
    created_at: str(r.created_at),
    completed_at: r.completed_at !== undefined ? str(r.completed_at) : '',
    output: str(r.output),
    stderr: str(r.stderr),
    exit_code: JOB_RESULT_STATUSES.has(status) ? num(r.exit_code) : null,
    result_detail: str(r.result_detail),
    script_version: str(r.script_version),
    script_hash: str(r.script_hash),
  }
}

export function parseJobList(data: unknown): JobRecord[] {
  if (!Array.isArray(data)) throw new Error('unexpected response shape')
  const list: JobRecord[] = []
  for (const item of data) {
    const j = parseJobRecord(item)
    if (j !== null) list.push(j)
  }
  return list
}

function strArray(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((v): v is string => typeof v === 'string')
    : []
}

function parseBatchStep(value: unknown): BatchStep | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  return {
    index: num(r.Index),
    steward_ids: strArray(r.StewardIDs),
    status: str(r.Status),
    started_at: str(r.StartedAt),
    completed_at: str(r.CompletedAt),
    failed_ids: strArray(r.FailedIDs),
    rollback_job_id: str(r.RollbackJobID),
  }
}

function parseControlActions(value: unknown): BatchControlAction[] {
  if (!Array.isArray(value)) return []
  return value.flatMap((item) => {
    if (typeof item !== 'object' || item === null) return []
    const r = item as Record<string, unknown>
    const action = str(r.Action)
    return action ? [{ action, actor: str(r.Actor), at: str(r.At) }] : []
  })
}

export function parseBatchJob(value: unknown): BatchJob | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const id = str(r.ID)
  if (!id) return null
  return {
    id,
    tenant_id: str(r.TenantID),
    selector: str(r.Selector),
    status: str(r.Status),
    targets: strArray(r.Targets),
    created_at: str(r.CreatedAt),
    updated_at: str(r.UpdatedAt),
    initiated_by: str(r.InitiatedBy),
    steps: Array.isArray(r.Steps)
      ? r.Steps.flatMap((s) => {
          const parsed = parseBatchStep(s)
          return parsed ? [parsed] : []
        })
      : [],
    pause_reason: str(r.PauseReason),
    control_actions: parseControlActions(r.ControlActions),
  }
}

export function parseBatchJobList(data: unknown): BatchJob[] {
  if (!Array.isArray(data)) throw new Error('unexpected response shape')
  const list: BatchJob[] = []
  for (const item of data) {
    const j = parseBatchJob(item)
    if (j !== null) list.push(j)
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

// ── useScriptList ─────────────────────────────────────────────────────────────

export interface UseScriptListResult {
  scripts: ScriptMetadata[]
  loading: boolean
  error: string | null
  fetchedAtMs: number
  retry: () => void
}

export function useScriptList(): UseScriptListResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome<ScriptMetadata[]> | null>(null)
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const key = `scripts:${attempt}`

  useEffect(() => {
    let cancelled = false
    apiFetch('/api/v1/scripts')
      .then(async (response) => {
        if (!response.ok) throw new Error(`GET /api/v1/scripts — ${response.status}`)
        const body: unknown = await response.json()
        const parsed = parseScriptList((body as Record<string, unknown> | null)?.data)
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
              : 'GET /api/v1/scripts — request failed',
          fetchedAtMs: Date.now(),
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, attempt])

  const current = outcome?.key === key ? outcome : null
  return {
    scripts: current?.data ?? [],
    loading: current === null,
    error: current?.error ?? null,
    fetchedAtMs: current?.fetchedAtMs ?? 0,
    retry,
  }
}

// ── useRunList ────────────────────────────────────────────────────────────────

export interface UseRunListResult {
  runs: RunRecord[]
  loading: boolean
  error: string | null
  retry: () => void
}

export function useRunList(): UseRunListResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome<RunRecord[]> | null>(null)
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const key = `runs:${attempt}`

  useEffect(() => {
    let cancelled = false
    apiFetch('/api/v1/runs')
      .then(async (response) => {
        if (!response.ok) throw new Error(`GET /api/v1/runs — ${response.status}`)
        const body: unknown = await response.json()
        const parsed = parseRunList((body as Record<string, unknown> | null)?.data)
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
              : 'GET /api/v1/runs — request failed',
          fetchedAtMs: Date.now(),
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, attempt])

  const current = outcome?.key === key ? outcome : null
  return {
    runs: current?.data ?? [],
    loading: current === null,
    error: current?.error ?? null,
    retry,
  }
}

// ── useRunStatus (polls until terminal) ───────────────────────────────────────

export const RUN_POLL_INTERVAL = 3000
export const RUN_TERMINAL = new Set(['completed', 'failed', 'cancelled'])

// An answer is matched to its run, not to a poll, so the last one stays in use
// while the next poll is in flight.
interface RunOutcome<T> {
  runId: string
  data: T | undefined
  error: string | undefined
}

// A failed poll keeps what the same run last returned and adds the error.
function failedPoll<T>(
  prev: RunOutcome<T> | null,
  runId: string,
  cause: unknown,
): RunOutcome<T> {
  return {
    runId,
    data: prev !== null && prev.runId === runId ? prev.data : undefined,
    error: cause instanceof Error && cause.message ? cause.message : 'request failed',
  }
}

export interface UseRunStatusResult {
  run: RunRecord | null
  loading: boolean
  error: string | null
}

export function useRunStatus(runId: string | null): UseRunStatusResult {
  const [outcome, setOutcome] = useState<RunOutcome<RunRecord> | null>(null)

  const current = outcome !== null && outcome.runId === runId ? outcome : null

  useEffect(() => {
    if (!runId) return
    let cancelled = false
    let timer: ReturnType<typeof setTimeout> | undefined
    // The next request is scheduled when the previous one answered or failed,
    // so a slow answer is used and only one request is in flight.
    const load = () => {
      apiFetch(`/api/v1/runs/${encodeURIComponent(runId)}`)
        .then(async (response) => {
          if (!response.ok)
            throw new Error(`GET /api/v1/runs/${runId} — ${response.status}`)
          const body: unknown = await response.json()
          const parsed = parseRunRecord((body as Record<string, unknown> | null)?.data)
          if (cancelled) return
          if (parsed !== null) {
            setOutcome({ runId, data: parsed, error: undefined })
          }
          if (parsed === null || !RUN_TERMINAL.has(parsed.status))
            timer = setTimeout(load, RUN_POLL_INTERVAL)
        })
        .catch((cause: unknown) => {
          if (cancelled) return
          setOutcome((prev) => failedPoll(prev, runId, cause))
          timer = setTimeout(load, RUN_POLL_INTERVAL)
        })
    }
    load()
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [runId])

  return {
    run: current?.data ?? null,
    loading: runId !== null && current === null,
    error: current?.error ?? null,
  }
}

// ── useRunJobs (polls while run is non-terminal) ──────────────────────────────

export interface UseRunJobsResult {
  jobs: JobRecord[]
  loading: boolean
  error: string | null
}

export function useRunJobs(
  runId: string | null,
  isRunTerminal: boolean,
): UseRunJobsResult {
  const [outcome, setOutcome] = useState<RunOutcome<JobRecord[]> | null>(null)

  // Also runs once more when the run turns terminal: the jobs answer of the
  // last poll can be older than the status answer that ended the polling.
  useEffect(() => {
    if (!runId) return
    let cancelled = false
    let timer: ReturnType<typeof setTimeout> | undefined
    // The next request is scheduled when the previous one answered or failed,
    // so a slow answer is used and only one request is in flight.
    const load = () => {
      apiFetch(`/api/v1/runs/${encodeURIComponent(runId)}/jobs`)
        .then(async (response) => {
          if (!response.ok)
            throw new Error(`GET /api/v1/runs/${runId}/jobs — ${response.status}`)
          const body: unknown = await response.json()
          const parsed = parseJobList((body as Record<string, unknown> | null)?.data)
          if (cancelled) return
          setOutcome({ runId, data: parsed, error: undefined })
          if (!isRunTerminal) timer = setTimeout(load, RUN_POLL_INTERVAL)
        })
        .catch((cause: unknown) => {
          if (cancelled) return
          setOutcome((prev) => failedPoll(prev, runId, cause))
          if (!isRunTerminal) timer = setTimeout(load, RUN_POLL_INTERVAL)
        })
    }
    load()
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [runId, isRunTerminal])

  const current = outcome !== null && outcome.runId === runId ? outcome : null
  return {
    jobs: current?.data ?? [],
    loading: runId !== null && current === null,
    error: current?.error ?? null,
  }
}

// ── useJobList ────────────────────────────────────────────────────────────────

export interface UseJobListResult {
  jobs: BatchJob[]
  loading: boolean
  error: string | null
  retry: () => void
  /** Re-reads the list and keeps the rows on screen until the answer arrives. */
  refresh: () => void
}

export function useJobList(): UseJobListResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome<BatchJob[]> | null>(null)
  const [refreshes, setRefreshes] = useState(0)
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const refresh = useCallback(() => setRefreshes((n) => n + 1), [])
  const key = `jobs:${attempt}`

  useEffect(() => {
    let cancelled = false
    apiFetch('/api/v1/jobs')
      .then(async (response) => {
        if (!response.ok) throw new Error(`GET /api/v1/jobs — ${response.status}`)
        const body: unknown = await response.json()
        const parsed = parseBatchJobList((body as Record<string, unknown> | null)?.data)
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
              : 'GET /api/v1/jobs — request failed',
          fetchedAtMs: Date.now(),
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, attempt, refreshes])

  const current = outcome?.key === key ? outcome : null
  return {
    jobs: current?.data ?? [],
    loading: current === null,
    error: current?.error ?? null,
    retry,
    refresh,
  }
}

// ── useBatchJob (polls while pending or running) ──────────────────────────────

export const BATCH_JOB_ACTIVE = new Set(['pending', 'running'])

export interface UseBatchJobResult {
  job: BatchJob | null
  loading: boolean
  error: string | null
  /** Re-reads the job now; a paused or finished job is otherwise not polled. */
  refresh: () => void
}

interface BatchJobState {
  jobId: string
  data: BatchJob | undefined
  error: string | undefined
}

export function useBatchJob(jobId: string | null): UseBatchJobResult {
  const [state, setState] = useState<BatchJobState | null>(null)
  const [refreshes, setRefreshes] = useState(0)
  const refresh = useCallback(() => setRefreshes((n) => n + 1), [])

  useEffect(() => {
    if (!jobId) return
    let cancelled = false
    let timer: ReturnType<typeof setTimeout> | undefined
    // The next request is scheduled when an answer arrives, so an answer slower
    // than the interval is still used instead of being dropped by the next tick.
    const load = () => {
      // Asking again helps after a network or server failure, not after an
      // answer that will stay the same (404, 403, a body that is not a job).
      let retry = true
      apiFetch(`/api/v1/jobs/${encodeURIComponent(jobId)}`)
        .then(async (response) => {
          if (!response.ok) {
            retry = response.status >= 500 || response.status === 408 || response.status === 429
            throw new Error(`GET /api/v1/jobs/${jobId} — ${response.status}`)
          }
          const body: unknown = await response.json()
          const parsed = parseBatchJob((body as Record<string, unknown> | null)?.data)
          if (parsed === null) {
            retry = false
            throw new Error('unexpected response shape')
          }
          if (cancelled) return
          setState({ jobId, data: parsed, error: undefined })
          if (BATCH_JOB_ACTIVE.has(parsed.status)) timer = setTimeout(load, RUN_POLL_INTERVAL)
        })
        .catch((cause: unknown) => {
          if (cancelled) return
          // A failed request keeps what the same job last returned.
          setState((prev) => ({
            jobId,
            data: prev?.jobId === jobId ? prev.data : undefined,
            error: cause instanceof Error && cause.message ? cause.message : 'request failed',
          }))
          if (retry) timer = setTimeout(load, RUN_POLL_INTERVAL)
        })
    }
    load()
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [jobId, refreshes])

  // Matched to the job ID, so one job's answer is never returned for another.
  const current = state !== null && state.jobId === jobId ? state : null
  return {
    job: current?.data ?? null,
    loading: jobId !== null && current === null,
    error: current?.error ?? null,
    refresh,
  }
}

// ── setPrivilege (Issue #5447) ────────────────────────────────────────────────

export interface SetPrivilegeBody {
  param_platform_bindings: Record<string, string>
}

async function serverErrorMessage(response: Response): Promise<string> {
  const errBody = (await response.json().catch(() => null)) as Record<string, unknown> | null
  const err = errBody?.error
  return typeof err === 'string'
    ? err
    : typeof err === 'object' && err !== null
      ? str((err as Record<string, unknown>).message)
      : ''
}

/**
 * PUT /api/v1/scripts/{id}/privilege (platform bindings only; the permission
 * list is per version, see setVersionPermissions). script:admin is Strong + presence gated,
 * so apiFetch runs the passkey tap before the retried request. A 401 that
 * survives apiFetch means the tap was cancelled or failed: nothing was saved.
 * Other non-ok responses throw the server's message verbatim.
 */
export async function setPrivilege(scriptId: string, body: SetPrivilegeBody): Promise<void> {
  const response = await apiFetch(`/api/v1/scripts/${encodeURIComponent(scriptId)}/privilege`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (response.ok) return
  if (response.status === 401) {
    throw new Error('Passkey confirmation was cancelled or failed — nothing was saved')
  }
  throw new Error((await serverErrorMessage(response)) || `Saving privilege failed — ${response.status}`)
}

// ── Per-version permission list ───────────────────────────────────────────────

export type VersionPermissionsState = 'edited' | 'received'

export interface VersionPermissions {
  script_id: string
  version: string
  state: VersionPermissionsState
  items: string[]
  basic_set: string[]
  effective: string[]
  /** Absent when received, and when the list is owned by an ancestor tenant. */
  set_by?: string
  set_at?: string
  /** Compare-and-set token; 0 when no record exists. */
  revision: number
  approval_hash: string
}

export interface SetVersionPermissionsBody {
  items: string[]
  approval_hash: string
  revision: number
}

/** A non-ok permissions response; status drives the reload offer on 409. */
export class VersionPermissionsError extends Error {
  readonly status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = 'VersionPermissionsError'
    this.status = status
  }
}

function strictStringArray(value: unknown): string[] | null {
  if (!Array.isArray(value)) return null
  const out: string[] = []
  for (const v of value) {
    if (typeof v !== 'string') return null
    out.push(v)
  }
  return out
}

/** Validates the permissions record; null when any required field is malformed. */
export function parseVersionPermissions(value: unknown): VersionPermissions | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  if (typeof r.script_id !== 'string' || typeof r.version !== 'string') return null
  if (r.state !== 'edited' && r.state !== 'received') return null
  const items = strictStringArray(r.items)
  const basic = strictStringArray(r.basic_set)
  const effective = strictStringArray(r.effective)
  if (items === null || basic === null || effective === null) return null
  if (typeof r.revision !== 'number' || !Number.isInteger(r.revision) || r.revision < 0) return null
  if (typeof r.approval_hash !== 'string') return null
  if (r.set_by !== undefined && typeof r.set_by !== 'string') return null
  if (r.set_at !== undefined && typeof r.set_at !== 'string') return null
  const out: VersionPermissions = {
    script_id: r.script_id,
    version: r.version,
    state: r.state,
    items,
    basic_set: basic,
    effective,
    revision: r.revision,
    approval_hash: r.approval_hash,
  }
  if (r.set_by) out.set_by = r.set_by as string
  if (r.set_at) out.set_at = r.set_at as string
  return out
}

function versionPermissionsPath(scriptId: string, version: string): string {
  return `/api/v1/scripts/${encodeURIComponent(scriptId)}/versions/${encodeURIComponent(version)}/permissions`
}

async function readVersionPermissions(response: Response, failure: string): Promise<VersionPermissions> {
  if (!response.ok) {
    throw new VersionPermissionsError(
      (await serverErrorMessage(response)) || `${failure} — ${response.status}`,
      response.status,
    )
  }
  const body = (await response.json().catch(() => null)) as Record<string, unknown> | null
  const parsed = parseVersionPermissions(body?.data)
  if (parsed === null) throw new VersionPermissionsError('unexpected response shape', response.status)
  return parsed
}

/** GET /api/v1/scripts/{id}/versions/{version}/permissions (script:admin, no tap). */
export async function getVersionPermissions(scriptId: string, version: string): Promise<VersionPermissions> {
  const response = await apiFetch(versionPermissionsPath(scriptId, version))
  return readVersionPermissions(response, 'Loading permissions failed')
}

/**
 * PUT /api/v1/scripts/{id}/versions/{version}/permissions. script:admin is
 * presence gated; apiFetch runs the passkey tap. A 401 that survives apiFetch
 * means the tap was cancelled or failed: nothing was saved.
 */
export async function setVersionPermissions(
  scriptId: string,
  version: string,
  body: SetVersionPermissionsBody,
): Promise<VersionPermissions> {
  const response = await apiFetch(versionPermissionsPath(scriptId, version), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (response.status === 401) {
    throw new VersionPermissionsError(
      'Passkey confirmation was cancelled or failed — nothing was saved',
      401,
    )
  }
  return readVersionPermissions(response, 'Saving permissions failed')
}

/**
 * DELETE /api/v1/runs/{run_id}. The route needs strong assurance, so apiFetch
 * runs the step-up itself. A non-ok response throws the server's message
 * verbatim (a 409 means the run had already finished).
 */
export async function cancelRun(runId: string): Promise<void> {
  const response = await apiFetch(`/api/v1/runs/${encodeURIComponent(runId)}`, {
    method: 'DELETE',
  })
  if (response.ok) return
  throw new Error((await serverErrorMessage(response)) || `Cancel failed — ${response.status}`)
}

export type BatchJobAction = 'pause' | 'resume' | 'cancel'

/**
 * POST /api/v1/jobs/{id}/pause|resume|cancel. A non-ok response throws the
 * server's message verbatim (a 409 means the job's state no longer allows the
 * action).
 */
export async function controlBatchJob(jobId: string, action: BatchJobAction): Promise<void> {
  const path = `/api/v1/jobs/${encodeURIComponent(jobId)}/${action}`
  const response = await apiFetch(path, { method: 'POST' })
  if (response.ok) return
  throw new Error((await serverErrorMessage(response)) || `POST ${path} — ${response.status}`)
}
