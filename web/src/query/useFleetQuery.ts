// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Questions about the fleet (Issue #6542).
 *
 *   GET  /api/v1/query/kinds → useQueryKinds (the fact kinds this account may ask, the
 *                              operators, and the tables of its raw queries)
 *   POST /api/v1/query       → useFleetQuestion (Strong assurance with a presence tap)
 *   POST /api/v1/query/raw   → useFleetQuestion, for a question in SQL
 *
 * apiFetch and StepUpModal handle the presence tap and the tenant crossing. A
 * cancelled one comes back as the original 401, which is the 'cancelled' failure.
 *
 * Security A9.1: host names, cells and reasons come from devices. Every wire value
 * is coerced here and rendered as JSX text only. No entry of the answer is dropped:
 * an unreadable entry or an unknown outcome is shown as failed.
 */
import { useCallback, useEffect, useState } from 'react'
import { apiFetch, unwrapEnvelope } from '../api/client.ts'

const kindsPath = '/api/v1/query/kinds'
const queryPath = '/api/v1/query'
const rawQueryPath = '/api/v1/query/raw'

export interface FactKind {
  name: string
  description: string
  source: string
  columns: string[]
  /** 'number', 'version' or 'release' by column name; a text column has no entry. */
  orders: Map<string, string>
}

/** A table that a raw query may name. */
export interface RawTable {
  name: string
  platforms: string[]
  columns: string[]
}

export interface Kinds {
  kinds: FactKind[]
  operators: string[]
  /** Whether this account may send raw queries. */
  raw: boolean
  rawTables: RawTable[]
}

export interface QueryFilter {
  column: string
  op: string
  value: string
}

/** A question names its devices by a selector or, to narrow an answer, by their ids. */
export type Target = { selector: string } | { devices: string[] }

/** A question over a fact kind, or a raw query. It is the body of the request. */
export type Question = ({ kind: string; filters: QueryFilter[] } | { sql: string }) & Target

const outcomes = ['answered', 'partial', 'not_reached', 'not_available', 'no_data', 'failed', 'refused'] as const
export type Outcome = (typeof outcomes)[number]

export interface DeviceAnswer {
  deviceId: string
  hostname: string
  tenantId: string
  outcome: Outcome
  /** 'live' or 'stored'. */
  source: string
  observedAt: string
  lastSeen: string
  reason: string
  rows: Map<string, string>[]
  /** Rows left out because greater or less could not compare their value. */
  notCompared: number
}

export interface Answer {
  source: string
  columns: string[]
  askedAt: string
  unknownIds: number
  /** The sum of notCompared over the devices. */
  notCompared: number
  /** What the controller says the rows do not hold. */
  notes: string[]
  devices: DeviceAnswer[]
}

export function str(value: unknown): string {
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return typeof value === 'string' ? value : ''
}

export function record(value: unknown): Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {}
}

export function list(value: unknown): unknown[] {
  return Array.isArray(value) ? value : []
}

export function strings(value: unknown): string[] {
  return list(value).filter((v): v is string => typeof v === 'string' && v !== '')
}

export function parseKinds(data: unknown): Kinds {
  const payload = record(data)
  if (!Array.isArray(payload.kinds)) throw new Error('unexpected response shape')
  const kinds = payload.kinds.map((item): FactKind => {
    const k = record(item)
    const orders = list(k.columns).map(record)
    return {
      name: str(k.name),
      description: str(k.description),
      source: str(k.source),
      columns: strings(list(k.columns).map((c) => record(c).name)),
      orders: new Map(
        orders.filter((c) => ['number', 'version', 'release'].includes(str(c.order))).map((c) => [str(c.name), str(c.order)]),
      ),
    }
  })
  const rawTables = list(payload.raw_tables).map((item): RawTable => {
    const t = record(item)
    return { name: str(t.name), platforms: strings(t.platforms), columns: strings(t.columns) }
  })
  return {
    kinds: kinds.filter((k) => k.name !== ''),
    operators: strings(payload.operators),
    raw: payload.raw === true,
    rawTables: rawTables.filter((t) => t.name !== ''),
  }
}

function count(value: unknown): number {
  return typeof value === 'number' && value > 0 ? value : 0
}

function parseDevice(item: unknown): DeviceAnswer {
  const d = record(item)
  const outcome = outcomes.find((o) => o === d.outcome)
  const reason = str(d.reason)
  return {
    deviceId: str(d.device_id),
    hostname: str(d.hostname),
    tenantId: str(d.tenant_id),
    outcome: outcome ?? 'failed',
    source: str(d.source),
    observedAt: str(d.observed_at),
    lastSeen: str(d.last_seen),
    reason: outcome === undefined ? reason || 'the controller sent no outcome this page knows' : reason,
    rows: list(d.rows).map((row) => new Map(Object.entries(record(row)).map(([k, v]) => [k, str(v)]))),
    notCompared: count(d.not_compared),
  }
}

export function parseAnswer(data: unknown): Answer {
  const payload = record(data)
  if (!Array.isArray(payload.devices)) throw new Error('unexpected response shape')
  const summary = record(payload.summary)
  return {
    source: str(payload.source),
    columns: strings(payload.columns),
    askedAt: str(payload.asked_at),
    unknownIds: count(summary.unknown_ids),
    notCompared: count(summary.not_compared),
    notes: strings(payload.notes),
    devices: payload.devices.map(parseDevice),
  }
}

/** The code and message of a refusal; empty when the body has none. */
export async function refusal(response: Response): Promise<{ code: string; message: string }> {
  const error = record(record(await response.json().catch(() => null)).error)
  return { code: str(error.code), message: str(error.message) }
}

export type KindsState =
  | { phase: 'loading' }
  | { phase: 'no-role'; message: string }
  | { phase: 'error'; message: string }
  | ({ phase: 'ready' } & Kinds)

async function loadKinds(): Promise<KindsState> {
  const response = await apiFetch(kindsPath)
  if (!response.ok) {
    const { code, message } = await refusal(response)
    if (code === 'NO_QUERY_ROLE') return { phase: 'no-role', message }
    return { phase: 'error', message: message || `GET ${kindsPath} — ${response.status}` }
  }
  const kinds = parseKinds(unwrapEnvelope<unknown>(await response.json()))
  const nothingToAsk = kinds.kinds.length === 0 && !kinds.raw
  return nothingToAsk ? { phase: 'no-role', message: '' } : { phase: 'ready', ...kinds }
}

export function useQueryKinds(): { state: KindsState; retry: () => void } {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<{ attempt: number; state: KindsState } | null>(null)

  useEffect(() => {
    let cancelled = false
    loadKinds()
      .catch((): KindsState => ({ phase: 'error', message: `GET ${kindsPath} — request failed` }))
      .then((state) => {
        if (!cancelled) setOutcome({ attempt, state })
      })
    return () => {
      cancelled = true
    }
  }, [attempt])

  return {
    state: outcome?.attempt === attempt ? outcome.state : { phase: 'loading' },
    retry: useCallback(() => setAttempt((n) => n + 1), []),
  }
}

export interface Failure {
  /** The HTTP status; 0 when there was no usable response. */
  status: number
  message: string
  /** Seconds of the Retry-After header of a 429; 0 when absent. */
  retryAfter: number
}

export type AskState =
  | { phase: 'idle' }
  | { phase: 'asking' }
  | ({ phase: 'failed'; question: Question } & Failure)
  | { phase: 'done'; answer: Answer; question: Question; seq: number }

async function postQuestion(path: string, question: Question): Promise<Answer | Failure> {
  const response = await apiFetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(question),
  })
  if (!response.ok) {
    return {
      status: response.status,
      message: (await refusal(response)).message || `POST ${path} — ${response.status}`,
      retryAfter: Math.max(0, Number(response.headers.get('Retry-After')) || 0),
    }
  }
  return parseAnswer(unwrapEnvelope<unknown>(await response.json()))
}

export function useFleetQuestion(): { state: AskState; ask: (question: Question) => Promise<void> } {
  const [state, setState] = useState<AskState>({ phase: 'idle' })
  const ask = useCallback(async (question: Question) => {
    setState({ phase: 'asking' })
    const path = 'sql' in question ? rawQueryPath : queryPath
    try {
      const result = await postQuestion(path, question)
      setState(
        'devices' in result
          ? { phase: 'done', answer: result, question, seq: Date.now() }
          : { phase: 'failed', question, ...result },
      )
    } catch {
      setState({ phase: 'failed', question, status: 0, message: `POST ${path} — no usable answer`, retryAfter: 0 })
    }
  }, [])
  return { state, ask }
}
