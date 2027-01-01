// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Scripts, runs, and jobs fetch/mutation hooks (Issue #2988).
 *
 * Endpoints covered:
 *   GET  /api/v1/scripts                        → useScriptList (script:admin: the library;
 *                                                 workflow:execute alone: the run-pick view, run_pick: true)
 *   GET  /api/v1/runs                           → useRunList
 *   GET  /api/v1/runs/{run_id}                  → useRunStatus (polls)
 *   GET  /api/v1/runs/{run_id}/jobs             → useRunJobs (polls while run is non-terminal)
 *   GET  /api/v1/jobs                           → useJobList
 *   GET  /api/v1/jobs/{id}                      → useBatchJob (polls while pending or running)
 *   POST /api/v1/jobs/{id}/pause|resume|cancel  → controlBatchJob
 *   DELETE /api/v1/runs/{run_id}                → cancelRun
 *   GET /api/v1/scripts/{id}/versions/{v}/run-workflow
 *                                               → useScriptRunWorkflow
 *   POST /api/v1/workflows/{id}/execute, GET .../executions/{exec_id}
 *                                               → startScriptRun, awaitScriptRunId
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
import {
  fetchVersionPermissions,
  parseVersionPermissionsCore,
  putVersionPermissions,
  serverErrorMessage,
  type SetVersionPermissionsBody,
  type VersionPermissionsCore,
} from '../permissions/versionPermissions.ts'
import { apiFetch } from '../api/client.ts'
import type { SignedProof } from '../fleet/signAction.ts'
import { RunError, startWorkflowRun } from '../workflow/runInputs.ts'
import { parseApiError } from '../workflow/workflowErrors.ts'
import { parseWorkflowExecution, workflowQuery, type WorkflowTarget } from '../workflow/useWorkflows.ts'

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
  /** Maximum execution time in nanoseconds (a Go time.Duration); 0 when the answer has none. */
  timeout: number
  /**
   * True when the controller answered the run-pick view (a caller with workflow:execute and not
   * script:admin): only what a run needs, so the administrator's fields above are empty and the
   * administrator's panels are not offered.
   */
  run_pick: boolean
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
  /** The workflow execution whose script step started the run; '' on every other run. */
  workflow_execution_id: string
  workflow_name: string
  /**
   * The kind of a person's signature over the run ('passkey' or 'certificate') and the
   * account that signed it; both '' on every other run.
   */
  signature_kind: string
  signed_by: string
  /** The username of signed_by; '' when the controller did not send it to this reader. */
  signed_by_name: string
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
  note: string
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
    timeout: num(r.timeout),
    run_pick: bool(r.run_pick),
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
    workflow_execution_id: str(r.workflow_execution_id),
    workflow_name: str(r.workflow_name),
    signature_kind: str(r.signature_kind),
    signed_by: str(r.signed_by),
    signed_by_name: str(r.signed_by_name),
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

// The job statuses for which the controller has recorded a result.
export const JOB_RESULT_STATUSES = new Set(['completed', 'failed'])

// jobExitCode is the exit code the script ended with, or null when it reported none, by
// the rule of cfg steward run-result. A job with a result_code has the controller's
// result in its place. The controller omits an exit code of 0, and a script that ends
// with 0 ends its job completed, so a failed job without one had none to report (the
// script timed out, for example).
function jobExitCode(status: string, r: Record<string, unknown>): number | null {
  if (!JOB_RESULT_STATUSES.has(status) || str(r.result_code) !== '') return null
  const code = num(r.exit_code)
  return status === 'failed' && code === 0 ? null : code
}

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
    exit_code: jobExitCode(status, r),
    result_detail: str(r.result_detail),
    note: str(r.note),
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
  /** Why reading the data again failed; the data shown is from the read before. */
  refreshError?: string
}

// ── useScriptList ─────────────────────────────────────────────────────────────

export interface UseScriptListResult {
  scripts: ScriptMetadata[]
  loading: boolean
  /** Why there is no list to show. */
  error: string | null
  /** Why reading a shown list again failed; null after a read that succeeded. */
  refreshError: string | null
  fetchedAtMs: number
  retry: () => void
  /** Re-reads the list while keeping the rows on screen. */
  refresh: () => void
}

export function useScriptList(): UseScriptListResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome<ScriptMetadata[]> | null>(null)
  const [refreshes, setRefreshes] = useState(0)
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const refresh = useCallback(() => setRefreshes((n) => n + 1), [])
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
        const message =
          cause instanceof Error && cause.message ? cause.message : 'GET /api/v1/scripts — request failed'
        // A failed re-read keeps the list that was read before.
        setOutcome((prev) =>
          prev?.key === key && prev.data !== undefined
            ? { ...prev, refreshError: message }
            : { key, error: message, fetchedAtMs: Date.now() },
        )
      })
    return () => {
      cancelled = true
    }
  }, [key, attempt, refreshes])

  const current = outcome?.key === key ? outcome : null
  return {
    scripts: current?.data ?? [],
    loading: current === null,
    error: current?.error ?? null,
    refreshError: current?.refreshError ?? null,
    fetchedAtMs: current?.fetchedAtMs ?? 0,
    retry,
    refresh,
  }
}

// ── useRunList ────────────────────────────────────────────────────────────────

/** Runs on one page of the run list. */
export const RUN_LIST_PAGE = 50

export interface UseRunListOptions {
  /** The tenant below the person's own to list; '' (the default) sends no ?tenant=. */
  tenant?: string
  /** Runs to skip, newest first. */
  offset?: number
  /** False: nothing is read yet and the list is loading. */
  enabled?: boolean
}

export interface UseRunListResult {
  runs: RunRecord[]
  /** Runs follow this page. */
  hasMore: boolean
  loading: boolean
  error: string | null
  retry: () => void
}

/** One page of GET /api/v1/runs. It asks for one run more than it returns, to know whether a page follows. */
export function useRunList({ tenant = '', offset = 0, enabled = true }: UseRunListOptions = {}): UseRunListResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome<RunRecord[]> | null>(null)
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const query = new URLSearchParams({ limit: String(RUN_LIST_PAGE + 1), offset: String(offset) })
  if (tenant !== '') query.set('tenant', tenant)
  const url = `/api/v1/runs?${query.toString()}`
  const key = `${url}:${attempt}`

  useEffect(() => {
    if (!enabled) return
    let cancelled = false
    apiFetch(url)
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
  }, [key, url, enabled])

  const current = outcome?.key === key ? outcome : null
  return {
    runs: (current?.data ?? []).slice(0, RUN_LIST_PAGE),
    hasMore: (current?.data?.length ?? 0) > RUN_LIST_PAGE,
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

export type { VersionPermissionsState, SetVersionPermissionsBody } from '../permissions/versionPermissions.ts'
export { VersionPermissionsError } from '../permissions/versionPermissions.ts'

/** The permission list of one script version. */
export interface VersionPermissions extends VersionPermissionsCore {
  script_id: string
}

/** Validates the permissions record; null when any required field is malformed. */
export function parseVersionPermissions(value: unknown): VersionPermissions | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  if (typeof r.script_id !== 'string') return null
  const core = parseVersionPermissionsCore(r)
  return core === null ? null : { script_id: r.script_id, ...core }
}

function versionPermissionsPath(scriptId: string, version: string): string {
  return `/api/v1/scripts/${encodeURIComponent(scriptId)}/versions/${encodeURIComponent(version)}/permissions`
}

/** GET /api/v1/scripts/{id}/versions/{version}/permissions (script:admin, no tap). */
export async function getVersionPermissions(scriptId: string, version: string): Promise<VersionPermissions> {
  return fetchVersionPermissions(versionPermissionsPath(scriptId, version), parseVersionPermissions)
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
  return putVersionPermissions(versionPermissionsPath(scriptId, version), body, parseVersionPermissions)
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

// ── Run now through the one-step workflow (Epic #6900) ────────────────────────
//
// Running a library script version now is one act: the controller derives the
// one-step workflow script-run-<script id> (numbered as the script version) from the
// script version, and it runs only when a person published or approved that version
// with a tap. Reading the state and running it are the only acts here; a person's run
// carries their passkey signature over that exact run (signLibraryRun), which is its
// one tap. Nothing is saved or published at run time.

export type RunWorkflowState = 'published' | 'unpublished'

const RUN_WORKFLOW_STATES: ReadonlySet<string> = new Set(['published', 'unpublished'])

/** The run-now state of a script version and the workflow it runs through. */
export interface ScriptRunWorkflow {
  state: RunWorkflowState
  workflow_id: string
  workflow_version: string
  /** The canonical hash of the workflow version the script version builds now. */
  content_hash: string
}

/** Validates the record; null when any field is malformed. */
export function parseScriptRunWorkflow(value: unknown): ScriptRunWorkflow | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  if (typeof r.state !== 'string' || !RUN_WORKFLOW_STATES.has(r.state)) return null
  if (typeof r.workflow_id !== 'string' || typeof r.workflow_version !== 'string') return null
  if (typeof r.content_hash !== 'string') return null
  return {
    state: r.state as RunWorkflowState,
    workflow_id: r.workflow_id,
    workflow_version: r.workflow_version,
    content_hash: r.content_hash,
  }
}

/** The name of the one-step workflow of library script scriptId. */
export function scriptRunWorkflowName(scriptId: string): string {
  return `script-run-${scriptId}`
}

/** GET .../run-workflow (workflow:execute, no tap). */
export async function getScriptRunWorkflow(
  scriptId: string,
  version: string,
  target: WorkflowTarget = {},
): Promise<ScriptRunWorkflow> {
  const path = `/api/v1/scripts/${encodeURIComponent(scriptId)}/versions/${encodeURIComponent(version)}/run-workflow${workflowQuery(target)}`
  const response = await apiFetch(path)
  if (!response.ok) {
    const errBody: unknown = await response.json().catch(() => null)
    const info = parseApiError(response.status, errBody)
    if (response.status === 409 && info.code === 'WORKFLOW_NAME_AMBIGUOUS' && info.holders.length > 0) {
      // More than one library of the chain holds the script: the caller picks one.
      throw new RunError('More than one library holds this script — pick the one to run', {}, info.code, info.holders)
    }
    throw new Error(info.message || `GET ${path} — ${response.status}`)
  }
  const body = (await response.json().catch(() => null)) as Record<string, unknown> | null
  const wf = parseScriptRunWorkflow(body?.data)
  if (wf === null) throw new Error('unexpected response shape')
  // Refuse an answer about any other workflow or version than the one asked for.
  if (wf.workflow_id !== scriptRunWorkflowName(scriptId) || wf.workflow_version !== version) {
    throw new Error('The controller answered for another workflow version — nothing was done')
  }
  return wf
}

export interface UseScriptRunWorkflowResult {
  runWorkflow: ScriptRunWorkflow | null
  loading: boolean
  error: string | null
  /** The libraries that hold the script when more than one does and no origin was named. */
  holders: string[]
  reload: () => void
}

/**
 * The run-workflow state of one script version; idle when version is null. tenant
 * names the run tenant below the caller's own ('' is the caller's own, sent as no
 * ?tenant=); origin names the library meant when more than one library of the run
 * tenant's chain holds the script.
 */
export function useScriptRunWorkflow(
  scriptId: string,
  version: string | null,
  origin?: string,
  tenant?: string,
): UseScriptRunWorkflowResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<(FetchOutcome<ScriptRunWorkflow> & { holders?: string[] }) | null>(null)
  const reload = useCallback(() => setAttempt((n) => n + 1), [])
  const key = `run-workflow:${scriptId}:${version ?? ''}:${tenant ?? ''}:${origin ?? ''}:${attempt}`

  useEffect(() => {
    if (version === null) return
    let cancelled = false
    getScriptRunWorkflow(scriptId, version, { tenant, origin })
      .then((wf) => {
        if (!cancelled) setOutcome({ key, data: wf, fetchedAtMs: Date.now() })
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setOutcome({
          key,
          error: cause instanceof Error && cause.message ? cause.message : 'Loading the run workflow failed',
          holders: cause instanceof RunError ? cause.holders : undefined,
          fetchedAtMs: Date.now(),
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, scriptId, version, origin, tenant])

  const current = outcome?.key === key ? outcome : null
  return {
    runWorkflow: current?.data ?? null,
    holders: current?.holders ?? [],
    loading: version !== null && current === null,
    error: current?.error ?? null,
    reload,
  }
}

/**
 * The run inputs of the one-step workflow: `targets` (a selector inside the run
 * tenant) and one `param_<name>` per parameter value. A run now sends them with the
 * run; a schedule or event trigger stores them as its variables.
 */
export function scriptRunInputs(targets: string, params: Record<string, string>): Record<string, string> {
  return Object.fromEntries([
    ...Object.entries(params).map(([name, value]) => [`param_${name}`, value] as const),
    ['targets', targets] as const,
  ])
}

/**
 * Runs the published one-step workflow at its exact version with the targets (a
 * selector inside the caller's tenant) and each parameter value as run inputs
 * (workflow:execute), with the person's signature over this run as run_signature;
 * the signature stands in for the presence tap. Returns the execution ID.
 */
export async function startScriptRun(
  wf: ScriptRunWorkflow,
  targets: string,
  params: Record<string, string>,
  runSignature: SignedProof,
  target: WorkflowTarget = {},
): Promise<string> {
  const inputs = scriptRunInputs(targets, params)
  const execId = await startWorkflowRun(wf.workflow_id, inputs, {}, target, undefined, wf.workflow_version, wf.content_hash, runSignature)
  if (execId === null) throw new Error('The controller accepted the run but named no execution')
  return execId
}

/**
 * Reading the execution a run now started is refused (403): the run started, but the caller
 * does not hold workflow:read, so its run ID cannot be learned. It is not a failed run.
 */
export class ExecutionReadRefusedError extends Error {
  readonly executionId: string
  constructor(executionId: string) {
    super(`The run started as execution ${executionId}; following it needs workflow:read`)
    this.name = 'ExecutionReadRefusedError'
    this.executionId = executionId
  }
}

export const RUN_ID_POLL_INTERVAL = 1000
export const RUN_ID_WAIT_LIMIT = 60_000

/**
 * Reads the execution until its run step names the run (variables.run_id) and
 * returns the run ID. An execution that ends without one started no run; the wait
 * is bounded by limitMs. tenant is the run tenant below the caller's own ('' is the
 * caller's own, sent as no ?tenant=), where the execution is read.
 */
export async function awaitScriptRunId(
  workflowId: string,
  execId: string,
  tenant = '',
  intervalMs = RUN_ID_POLL_INTERVAL,
  limitMs = RUN_ID_WAIT_LIMIT,
): Promise<string> {
  const path = `/api/v1/workflows/${encodeURIComponent(workflowId)}/executions/${encodeURIComponent(execId)}${workflowQuery({ tenant })}`
  const deadline = Date.now() + limitMs
  for (;;) {
    const response = await apiFetch(path)
    if (response.status === 403) throw new ExecutionReadRefusedError(execId)
    if (!response.ok) {
      throw new Error((await serverErrorMessage(response)) || `GET ${path} — ${response.status}`)
    }
    const execution = parseWorkflowExecution(await response.json().catch(() => null))
    const runId = execution?.variables?.run_id
    if (typeof runId === 'string' && runId !== '') return runId
    if (execution !== null && RUN_TERMINAL.has(execution.status)) {
      throw new Error(`The run did not start: ${execution.error || execution.status}`)
    }
    if (Date.now() >= deadline) {
      throw new Error(`Execution ${execId} has not started its run yet — check it in the workflow's runs`)
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs))
  }
}
