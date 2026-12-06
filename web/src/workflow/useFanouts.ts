// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * MSP-wide runs (Issue #6490): start one workflow in several tenants below the
 * caller's and follow the result.
 *
 *   POST /api/v1/workflows/{name}/fanout        → startFanout
 *   GET  /api/v1/workflows/fanouts              → useFanoutList
 *   GET  /api/v1/workflows/fanouts/{fanout_id}  → useFanout (polls, live status per target)
 *
 * The presence tap of the POST is the central step-up flow of apiFetch. A fan-out is
 * not idempotent: a transport failure after the request was sent says the runs may
 * have started instead of inviting a retry.
 *
 * Security A9.1: every wire string is coerced and rendered as JSX text only.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import { apiFetch } from '../api/client.ts'
import { RunError, type FieldErrors } from './runInputs.ts'
import { EXEC_POLL_INTERVAL } from './useWorkflows.ts'
import { knownErrorSentence, parseApiError, sessionEndedSentence, type TenantLabeler } from './workflowErrors.ts'

export type FanoutTargetStatus = 'pending' | 'started' | 'refused'
export type FanoutState = 'starting' | 'complete'

export interface FanoutExecution {
  status: string
  start_time: string
  end_time?: string
  error?: string
}

export interface FanoutTarget {
  tenant_id: string
  status: FanoutTargetStatus
  execution_id?: string
  reason?: string
  /** Live state of the run; absent when the caller may no longer act in that tenant. */
  execution?: FanoutExecution
}

export interface FanoutRecord {
  fanout_id: string
  workflow_name: string
  version: string
  origin_tenant: string
  started_by: { kind: string; id: string } | null
  started_at: string
  state: FanoutState
  targets: FanoutTarget[]
}

const TERMINAL = new Set(['completed', 'failed', 'cancelled'])

function str(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function opt(value: unknown): string | undefined {
  return typeof value === 'string' && value !== '' ? value : undefined
}

function obj(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

function parseExecution(value: unknown): FanoutExecution | undefined {
  const r = obj(value)
  if (r === null || str(r.status) === '') return undefined
  return {
    status: str(r.status),
    start_time: str(r.start_time),
    end_time: opt(r.end_time),
    error: opt(r.error),
  }
}

/* A target needs a tenant and a known status; anything else makes the whole record unreadable. */
export function parseFanoutTarget(value: unknown): FanoutTarget | null {
  const r = obj(value)
  if (r === null) return null
  const tenant_id = str(r.tenant_id)
  const status = r.status
  if (!tenant_id || (status !== 'pending' && status !== 'started' && status !== 'refused')) return null
  return {
    tenant_id,
    status,
    execution_id: opt(r.execution_id),
    reason: opt(r.reason),
    execution: parseExecution(r.execution),
  }
}

function parseTargets(value: unknown): FanoutTarget[] | null {
  if (!Array.isArray(value)) return null
  const out: FanoutTarget[] = []
  for (const item of value) {
    const t = parseFanoutTarget(item)
    if (t === null) return null
    out.push(t)
  }
  return out
}

/* A stored fan-out record (list item or one record). A missing fanout_id is an error, never an empty ID. */
export function parseFanoutRecord(value: unknown): FanoutRecord | null {
  const r = obj(value)
  if (r === null) return null
  const fanout_id = str(r.fanout_id)
  const targets = parseTargets(r.targets)
  const state = r.state
  if (!fanout_id || targets === null || (state !== 'starting' && state !== 'complete')) return null
  const by = obj(r.started_by)
  return {
    fanout_id,
    workflow_name: str(r.workflow_name),
    version: str(r.version),
    origin_tenant: str(r.origin_tenant),
    started_by: by !== null && str(by.kind) !== '' ? { kind: str(by.kind), id: str(by.id) } : null,
    started_at: str(r.started_at),
    state,
    targets,
  }
}

/* The 202 answer: a record whose every target was attempted. */
export function parseFanoutStart(value: unknown): FanoutRecord | null {
  const r = obj(value)
  if (r === null) return null
  const fanout_id = str(r.fanout_id)
  const targets = parseTargets(r.targets)
  if (!fanout_id || targets === null) return null
  return {
    fanout_id,
    workflow_name: str(r.workflow_name),
    version: str(r.version),
    origin_tenant: str(r.origin_tenant),
    started_by: null,
    started_at: str(r.started_at),
    state: 'complete',
    targets,
  }
}

/* `{fanouts, count}`; a null `fanouts` is an empty list, a malformed record is dropped, a malformed payload throws. */
export function parseFanoutList(data: unknown): FanoutRecord[] {
  const r = obj(data)
  if (r === null) throw new Error('unexpected response shape')
  if (r.fanouts === null) return []
  if (!Array.isArray(r.fanouts)) throw new Error('unexpected response shape')
  const list: FanoutRecord[] = []
  for (const item of r.fanouts) {
    const rec = parseFanoutRecord(item)
    if (rec !== null) list.push(rec)
  }
  return list
}

/* "N started, M refused" (and pending ones when there are any). */
export function fanoutSummary(targets: FanoutTarget[]): string {
  const n = (s: FanoutTargetStatus) => targets.filter((t) => t.status === s).length
  const pending = n('pending')
  return `${n('started')} started, ${n('refused')} refused${pending > 0 ? `, ${pending} not attempted` : ''}`
}

/* True when nothing more can change: no target pending and every started run terminal (or unreadable). */
export function fanoutSettled(record: FanoutRecord): boolean {
  if (record.targets.some((t) => t.status === 'pending')) return false
  return record.targets.every(
    (t) => t.status !== 'started' || t.execution === undefined || TERMINAL.has(t.execution.status),
  )
}

/* The state of a fan-out record in words; an unknown value is shown as it came. */
export function fanoutStateWords(state: string): string {
  switch (state) {
    case 'starting':
      return 'Starting'
    case 'complete':
      return 'Complete'
    default:
      return state
  }
}

export function reasonInWords(reason: string | undefined): string {
  switch (reason) {
    case 'start_refused':
      return 'the controller refused to start the run'
    case 'target_unavailable':
      return 'the tenant was no longer available'
    case undefined:
      return ''
    default:
      return reason
  }
}

/*
 * The tenants a run across tenants is sent to: always the explicit list the confirm step
 * named, for "All client tenants" too, so the controller runs in exactly what the user saw.
 */
export interface FanoutSelection {
  tenants: string[]
}

export const fanoutLostMessage =
  'The request was sent but no answer came back, so runs may have started. Look in “Runs across tenants” below before sending it again.'

/* RunError code of a start whose answer was lost (or unreadable): runs may have started. */
export const FANOUT_ANSWER_LOST = 'FANOUT_ANSWER_LOST'

/*
 * POST /api/v1/workflows/{name}/fanout. Throws a RunError (field errors kept for
 * invalid inputs) whose message is the sentence to show.
 */
export async function startFanout(
  workflowName: string,
  selection: FanoutSelection,
  inputs: Record<string, string | boolean>,
  variables: Record<string, string>,
  label?: TenantLabeler,
): Promise<FanoutRecord> {
  const body: Record<string, unknown> = { tenants: selection.tenants }
  if (Object.keys(inputs).length > 0) body.inputs = inputs
  if (Object.keys(variables).length > 0) body.variables = variables
  let response: Response
  try {
    response = await apiFetch(`/api/v1/workflows/${encodeURIComponent(workflowName)}/fanout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    })
  } catch {
    throw new RunError(fanoutLostMessage, {}, FANOUT_ANSWER_LOST)
  }
  if (!response.ok) {
    const errBody: unknown = await response.json().catch(() => null)
    const info = parseApiError(response.status, errBody)
    const fieldErrors: FieldErrors = {}
    const fields = (errBody as Record<string, unknown> | null)?.fields
    if (Array.isArray(fields)) {
      for (const f of fields) {
        const fr = obj(f)
        if (fr !== null && typeof fr.field === 'string' && typeof fr.message === 'string') fieldErrors[fr.field] = fr.message
      }
    }
    let message = knownErrorSentence(info, 'fanout', label)
    if (message === null && response.status === 401) {
      // A 401 that still carries the step-up challenge after apiFetch means the tap was
      // cancelled or failed; a plain 401 means the session is gone.
      message = (response.headers.get('WWW-Authenticate') ?? '').startsWith('CFGMS-StepUp')
        ? 'The passkey step was not completed. Nothing was started.'
        : sessionEndedSentence
    }
    if (message === null && response.status === 413) message = 'The inputs and variables are too large (over 256 KiB). Nothing was started.'
    throw new RunError(message ?? (info.message || `Run across tenants failed — ${response.status}`), fieldErrors, info.code, info.holders)
  }
  const record = parseFanoutStart(await response.json().catch(() => null))
  // The runs started; an answer that cannot be read must not look like a failure to retry.
  if (record === null) throw new RunError(fanoutLostMessage, {}, FANOUT_ANSWER_LOST)
  return record
}

// ── hooks ─────────────────────────────────────────────────────────────────────

export interface UseFanoutListResult {
  fanouts: FanoutRecord[]
  loading: boolean
  error: string | null
  /** The list shown is the answer of the last read, and that read succeeded. */
  loaded: boolean
  /** Number of successful reads so far (of this workflow's list). */
  reads: number
  /** Reads the list again; asked while a read is open, it runs once that read is done. */
  reload: () => void
  /** Reads the list again unless a read is open (a timer tick: skipped, never stacked). */
  reloadIfIdle: () => void
}

/*
 * The caller tenant's fan-outs of one workflow, newest first. Fetches only while
 * `enabled`. One read at a time: a read in flight is never cancelled by a new one (only
 * unmount, disabling or another workflow cancels it). A reload keeps the list read last
 * on screen until the new answer comes.
 */
export function useFanoutList(workflowName: string, enabled: boolean): UseFanoutListResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<{
    workflow: string
    attempt: number
    data: FanoutRecord[] | null
    error: string | null
    reads: number
  } | null>(null)
  const inFlightRef = useRef(false)
  const queuedRef = useRef(false)
  const reload = useCallback(() => {
    if (inFlightRef.current) {
      queuedRef.current = true
      return
    }
    setAttempt((n) => n + 1)
  }, [])
  const reloadIfIdle = useCallback(() => {
    if (!inFlightRef.current) setAttempt((n) => n + 1)
  }, [])
  useEffect(() => {
    if (!enabled) return
    let cancelled = false
    inFlightRef.current = true
    apiFetch('/api/v1/workflows/fanouts')
      .then(async (response) => {
        if (!response.ok) throw new Error(`GET /api/v1/workflows/fanouts — ${response.status}`)
        const parsed = parseFanoutList(await response.json())
        if (cancelled) return
        const data = parsed.filter((f) => f.workflow_name === workflowName)
        setOutcome((prev) => ({
          workflow: workflowName,
          attempt,
          data,
          error: null,
          reads: (prev !== null && prev.workflow === workflowName ? prev.reads : 0) + 1,
        }))
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        const error = cause instanceof Error && cause.message ? cause.message : 'request failed'
        setOutcome((prev) => {
          const mine = prev !== null && prev.workflow === workflowName ? prev : null
          return { workflow: workflowName, attempt, data: mine?.data ?? null, error, reads: mine?.reads ?? 0 }
        })
      })
      .finally(() => {
        if (cancelled) return
        inFlightRef.current = false
        if (queuedRef.current) {
          queuedRef.current = false
          setAttempt((n) => n + 1)
        }
      })
    return () => {
      cancelled = true
      inFlightRef.current = false
    }
  }, [attempt, enabled, workflowName])
  const current = outcome !== null && outcome.workflow === workflowName ? outcome : null
  return {
    fanouts: current?.data ?? [],
    loading: enabled && (current === null || current.attempt !== attempt),
    error: current?.error ?? null,
    loaded: current !== null && current.error === null && current.data !== null,
    reads: current?.reads ?? 0,
    reload,
    reloadIfIdle,
  }
}

/*
 * A start whose answer was lost. `baseline` is the fan-out IDs of a list read that is
 * known to be current when the start was sent, or null when there is none: then no entry
 * can be told apart as new. `reads` is the successful-read count a read must pass to have
 * been started after the start was sent.
 */
export interface LostFanoutStart {
  at: number
  baseline: string[] | null
  reads: number
}

/*
 * Marks a start about to be sent: now (for the 5-minute limit only) and the baseline. The
 * list is a baseline only when no read is open, its last read succeeded, and it has been
 * read successfully since the previous start this view sent (`readsAtLastStart`, null when
 * there was none): otherwise a run that start made may be missing from it. A read open
 * now started before the start, so it does not count as a read after it.
 */
export function lostStartMark(
  list: Pick<UseFanoutListResult, 'fanouts' | 'loaded' | 'loading' | 'reads'>,
  readsAtLastStart: number | null,
): LostFanoutStart {
  const fresh = !list.loading && list.loaded && (readsAtLastStart === null || list.reads > readsAtLastStart)
  return {
    at: Date.now(),
    baseline: fresh ? list.fanouts.map((f) => f.fanout_id) : null,
    reads: list.loading ? list.reads + 1 : list.reads,
  }
}

export const LOST_RELOAD_INTERVAL = 5000
/* The controller's deadline for working through a start (fanoutWriteTimeout). */
export const LOST_RELOAD_LIMIT = 5 * 60 * 1000

/*
 * What the console can say about a lost start:
 *   watching — the list is being reloaded, nothing to say yet;
 *   maybe    — with a baseline, an entry not in it that may be the run sent (its
 *              started_at as the server gave it);
 *   unknown  — without a baseline, the list was read after the start: no entry can be
 *              named as new, the user must check it;
 *   none     — five minutes passed and no new entry appeared.
 * The console does not know the signed-in principal's account ID (the session read gives
 * the username only, while started_by.id is the account ID), so it never claims an entry
 * is the run sent: it says "may be".
 */
export type LostFollow =
  | { kind: 'watching' }
  | { kind: 'maybe'; startedAt: string }
  | { kind: 'unknown' }
  | { kind: 'none' }

/*
 * What the list says about a lost start so far, or null while there is nothing to say.
 * With a baseline: the newest entry whose ID is not in it ('maybe'). Without one: once a
 * read started after the start has succeeded, 'unknown' (no entry and no time is named).
 */
export function lostOutcome(lost: LostFanoutStart, fanouts: FanoutRecord[], reads: number): LostFollow | null {
  if (lost.baseline !== null) {
    const known = lost.baseline
    const fresh = fanouts.find((f) => !known.includes(f.fanout_id))
    return fresh === undefined ? null : { kind: 'maybe', startedAt: fresh.started_at }
  }
  return reads > lost.reads ? { kind: 'unknown' } : null
}

/*
 * After a lost start, reload the list every LOST_RELOAD_INTERVAL (a tick is skipped while
 * a read is open) until lostOutcome has something to say, or LOST_RELOAD_LIMIT has passed
 * since the start was sent.
 */
export function useFollowLostStart(
  lost: LostFanoutStart | null,
  list: Pick<UseFanoutListResult, 'fanouts' | 'reads' | 'reloadIfIdle'>,
): LostFollow | null {
  const [expired, setExpired] = useState<LostFanoutStart | null>(null)
  const reloadRef = useRef(list.reloadIfIdle)
  useEffect(() => {
    reloadRef.current = list.reloadIfIdle
  })
  const outcome = lost === null ? null : lostOutcome(lost, list.fanouts, list.reads)
  const watching = lost !== null && outcome === null && expired !== lost
  useEffect(() => {
    if (!watching || lost === null) return
    const timer = setInterval(() => reloadRef.current(), LOST_RELOAD_INTERVAL)
    const stop = setTimeout(() => setExpired(lost), Math.max(0, lost.at + LOST_RELOAD_LIMIT - Date.now()))
    return () => {
      clearInterval(timer)
      clearTimeout(stop)
    }
  }, [watching, lost])
  if (lost === null) return null
  if (outcome !== null) return outcome
  return watching ? { kind: 'watching' } : { kind: 'none' }
}

export interface UseFanoutResult {
  record: FanoutRecord | null
  /** The first failure of the polls in a row; kept, not re-set, while they keep failing. */
  error: string | null
  /** Polling stopped on the error (a 404, or MAX_POLL_FAILURES failures in a row); `retry` resumes it. */
  stopped: boolean
  /**
   * A `starting` record with targets still pending, started more than ABANDON_AFTER ago by
   * the controller's clock, that this view has seen unchanged for ABANDON_OBSERVED: they
   * will not be attempted. Cleared if the record changes again.
   */
  abandoned: boolean
  retry: () => void
}

export const MAX_POLL_FAILURES = 5
/* Longer than the controller's 5-minute deadline for working through a start. */
export const ABANDON_AFTER = 6 * 60 * 1000
/* How long this view must itself have seen the record unchanged before calling it abandoned. */
export const ABANDON_OBSERVED = 60 * 1000
/* Unchanged this long, the record is polled every SLOW_POLL_INTERVAL instead. */
export const SLOW_AFTER = 30 * 1000
export const SLOW_POLL_INTERVAL = 10 * 1000
/* A poll that has not answered by then is given up and counts as a failed poll. */
export const POLL_TIME_LIMIT = 20 * 1000
export const pollTimeoutMessage = 'The controller did not answer within 20 seconds.'

class PollError extends Error {
  readonly final: boolean
  constructor(message: string, final: boolean) {
    super(message)
    this.final = final
  }
}

/*
 * `serverNow` is the poll response's Date header (the browser clock when it has none),
 * `observed` how long this view has seen the record unchanged (browser elapsed time). A
 * record without a readable started_at is judged by observation alone (ABANDON_AFTER).
 */
function isAbandoned(r: FanoutRecord, observed: number, serverNow: number): boolean {
  if (r.state !== 'starting' || !r.targets.some((t) => t.status === 'pending')) return false
  if (observed < ABANDON_OBSERVED) return false
  const started = Date.parse(r.started_at)
  if (Number.isFinite(started) && started > 0) return serverNow - started > ABANDON_AFTER
  return observed >= ABANDON_AFTER
}

interface PollState {
  id: string
  record: FanoutRecord | null
  abandoned: boolean
  /** Unchanged for SLOW_AFTER (or abandoned): polled every SLOW_POLL_INTERVAL. */
  slow: boolean
  error: string | null
  stopped: boolean
}

/*
 * GET /api/v1/workflows/fanouts/{id}, polled every EXEC_POLL_INTERVAL like a single run
 * (every SLOW_POLL_INTERVAL once the record has not changed for SLOW_AFTER), until the
 * record is settled (no pending target, every started run terminal). One poll at a time:
 * a tick while a poll is open is skipped, and a poll is given up after POLL_TIME_LIMIT.
 * Polling stops on a 404 or after MAX_POLL_FAILURES failures in a row; `retry` resumes
 * it. `initial` (the 202 answer) shows at once.
 */
export function useFanout(fanoutId: string | null, initial: FanoutRecord | null): UseFanoutResult {
  const [state, setState] = useState<PollState | null>(null)
  const [tick, setTick] = useState(0)
  const lastRef = useRef<{ id: string; json: string; changedAt: number } | null>(null)
  const failuresRef = useRef<{ id: string; count: number }>({ id: '', count: 0 })
  const inFlightRef = useRef(false)

  const current = fanoutId !== null && state?.id === fanoutId ? state : null
  const record = current?.record ?? (fanoutId !== null && initial?.fanout_id === fanoutId ? initial : null)
  const settled = current !== null && current.record !== null && fanoutSettled(current.record)
  const polling = fanoutId !== null && !settled && !(current?.stopped ?? false)
  const interval = current?.slow ? SLOW_POLL_INTERVAL : EXEC_POLL_INTERVAL

  useEffect(() => {
    if (!polling) return
    const timer = setInterval(() => {
      if (!inFlightRef.current) setTick((n) => n + 1)
    }, interval)
    return () => clearInterval(timer)
  }, [polling, interval, fanoutId])

  useEffect(() => {
    if (fanoutId === null) return
    let cancelled = false
    if (failuresRef.current.id !== fanoutId) failuresRef.current = { id: fanoutId, count: 0 }
    const controller = new AbortController()
    let limit: ReturnType<typeof setTimeout> | undefined
    const timedOut = new Promise<never>((_, reject) => {
      limit = setTimeout(() => {
        controller.abort()
        reject(new PollError(pollTimeoutMessage, false))
      }, POLL_TIME_LIMIT)
    })
    const read = async (): Promise<{ parsed: FanoutRecord; serverNow: number }> => {
      const response = await apiFetch(`/api/v1/workflows/fanouts/${encodeURIComponent(fanoutId)}`, {
        signal: controller.signal,
      })
      if (!response.ok) {
        const info = parseApiError(response.status, await response.json().catch(() => null))
        throw new PollError(
          knownErrorSentence(info, 'target') ?? (info.message || `GET fan-out — ${response.status}`),
          response.status === 404,
        )
      }
      const parsed = parseFanoutRecord(await response.json())
      if (parsed === null) throw new PollError('unexpected response shape', false)
      const date = Date.parse(response.headers.get('Date') ?? '')
      return { parsed, serverNow: Number.isFinite(date) ? date : Date.now() }
    }
    inFlightRef.current = true
    Promise.race([read(), timedOut])
      .then(({ parsed, serverNow }) => {
        if (cancelled) return
        const now = Date.now()
        const json = JSON.stringify(parsed)
        const last = lastRef.current
        const same = last !== null && last.id === fanoutId && last.json === json
        const changedAt = same ? last.changedAt : now
        lastRef.current = { id: fanoutId, json, changedAt }
        failuresRef.current = { id: fanoutId, count: 0 }
        const abandoned = isAbandoned(parsed, now - changedAt, serverNow)
        const slow = abandoned || now - changedAt >= SLOW_AFTER
        setState({ id: fanoutId, record: parsed, abandoned, slow, error: null, stopped: false })
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        const message = cause instanceof Error && cause.message ? cause.message : 'request failed'
        failuresRef.current = { id: fanoutId, count: failuresRef.current.count + 1 }
        const final = cause instanceof PollError && cause.final
        const stop = final || failuresRef.current.count >= MAX_POLL_FAILURES
        setState((prev) => {
          const mine = prev !== null && prev.id === fanoutId ? prev : null
          return {
            id: fanoutId,
            record: mine?.record ?? null,
            abandoned: mine?.abandoned ?? false,
            slow: false,
            // The first failure stays on screen (not re-announced each poll); a final 404 replaces it.
            error: mine !== null && mine.error !== null && !final ? mine.error : message,
            stopped: stop,
          }
        })
      })
      .finally(() => {
        clearTimeout(limit)
        if (!cancelled) inFlightRef.current = false
      })
    return () => {
      cancelled = true
      clearTimeout(limit)
      controller.abort()
      inFlightRef.current = false
    }
  }, [fanoutId, tick])

  const retry = useCallback(() => {
    if (fanoutId === null) return
    failuresRef.current = { id: fanoutId, count: 0 }
    setState((prev) => (prev !== null && prev.id === fanoutId ? { ...prev, stopped: false } : prev))
    if (!inFlightRef.current) setTick((n) => n + 1)
  }, [fanoutId])

  return {
    record,
    error: current?.error ?? null,
    stopped: current?.stopped ?? false,
    abandoned: current?.abandoned ?? false,
    retry,
  }
}
