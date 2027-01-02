// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Query sets (Issue #6542).
 *
 *   GET            /api/v1/rbac/query-sets        → useQuerySets
 *   GET            /api/v1/rbac/query-sets/kinds  → useQueryCatalog
 *   GET            /api/v1/rbac/query-sets/{id}   → readQuerySet
 *   POST, PUT, DELETE (a presence tap)            → saveQuerySet, deleteQuerySet
 *
 * apiFetch and StepUpModal handle the presence tap and the tenant crossing. A
 * cancelled one, and a crossing asked for after the tap, come back as a 401.
 *
 * Security A9.1: every wire value is coerced here and rendered as JSX text only.
 */
import { useCallback, useEffect, useState } from 'react'
import { apiFetch, unwrapEnvelope } from '../api/client.ts'
import { list, record, refusal, str, strings } from '../query/useFleetQuery.ts'
import { crossingChallengeError, crossingRequiredText } from '../tenants/useTenantCrossings.ts'

export const querySetsPath = '/api/v1/rbac/query-sets'

export interface QuerySet {
  id: string
  /** Empty for a shipped set. */
  tenantId: string
  name: string
  description: string
  factKinds: string[]
  tables: string[]
  allowRaw: boolean
  version: number
  readOnly: boolean
}

export interface CatalogKind {
  name: string
  description: string
  private: boolean
  tables: string[]
}

export interface CatalogTable {
  name: string
  private: boolean
  commandLines: boolean
}

export interface RiskyTable {
  name: string
  risks: { platforms: string[]; reason: string }[]
}

export interface Catalog {
  kinds: CatalogKind[]
  tables: CatalogTable[]
  risky: RiskyTable[]
}

/** What a person types to make or change a set. */
export interface QuerySetDraft {
  tenantId: string
  name: string
  description: string
  factKinds: string[]
  tables: string[]
  allowRaw: boolean
}

export function parseQuerySet(value: unknown): QuerySet {
  const s = record(value)
  const id = str(s.id)
  if (id === '') throw new Error('unexpected response shape')
  return {
    id,
    tenantId: str(s.tenant_id),
    name: str(s.name) || id,
    description: str(s.description),
    factKinds: strings(s.fact_kinds),
    tables: strings(s.tables),
    allowRaw: s.allow_raw === true,
    version: typeof s.version === 'number' ? s.version : 0,
    readOnly: s.read_only === true,
  }
}

export function parseQuerySets(data: unknown): QuerySet[] {
  if (!Array.isArray(data)) throw new Error('unexpected response shape')
  return data.map(parseQuerySet)
}

export function parseCatalog(data: unknown): Catalog {
  const c = record(data)
  if (!Array.isArray(c.kinds) || !Array.isArray(c.tables)) throw new Error('unexpected response shape')
  return {
    kinds: c.kinds.map((item) => {
      const k = record(item)
      return { name: str(k.name), description: str(k.description), private: k.private === true, tables: strings(k.tables) }
    }),
    tables: c.tables.map((item) => {
      const t = record(item)
      return { name: str(t.name), private: t.private === true, commandLines: t.command_lines === true }
    }),
    risky: list(c.risky_tables).map((item) => {
      const t = record(item)
      return {
        name: str(t.name),
        risks: list(t.risks).map((risk) => ({
          platforms: strings(record(risk).platforms),
          reason: str(record(risk).reason),
        })),
      }
    }),
  }
}

/** A request the controller did not carry out, with its status, code and message. */
export class RequestRefused extends Error {
  readonly status: number
  readonly code: string
  constructor(status: number, code: string, message: string) {
    super(message)
    this.name = 'RequestRefused'
    this.status = status
    this.code = code
  }
}

/** Sends one request and returns the data of a 2xx answer; throws RequestRefused otherwise. */
export async function send(path: string, init: RequestInit = {}): Promise<unknown> {
  const method = init.method ?? 'GET'
  let response: Response
  try {
    response = await apiFetch(path, init)
  } catch {
    const unknown = method === 'GET' ? '' : ' It may or may not have been carried out; reload to check.'
    throw new RequestRefused(0, '', `${method} ${path} got no answer.${unknown}`)
  }
  if (response.status === 401) {
    const body = record(await response.json().catch(() => null))
    const nothing = method === 'GET' ? '' : 'Nothing was changed. '
    if (body.error === crossingChallengeError) {
      throw new RequestRefused(401, crossingChallengeError, nothing + crossingRequiredText)
    }
    throw new RequestRefused(401, '', `${nothing}The passkey check was cancelled.`)
  }
  if (!response.ok) {
    const { code, message } = await refusal(response)
    throw new RequestRefused(response.status, code, message || `${method} ${path} — ${response.status}`)
  }
  return unwrapEnvelope<unknown>(await response.json().catch(() => null))
}

export function failureText(cause: unknown): string {
  return cause instanceof Error && cause.message ? cause.message : 'The request failed'
}

export interface Read<T> {
  /** The last answer; kept while a reload runs. */
  data: T | null
  error: string | null
  /** The HTTP status of the error; 0 when there is none. */
  status: number
  reload: () => void
  /** Changes the held answer with what a write answered, until the next read. */
  update: (change: (data: T) => T) => void
}

export function useRead<T>(path: string, parse: (data: unknown) => T): Read<T> {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<{ attempt: number; data: T | null; error: string | null; status: number }>({
    attempt: -1,
    data: null,
    error: null,
    status: 0,
  })

  useEffect(() => {
    let cancelled = false
    send(path)
      .then(parse)
      .then(
        (data) => {
          if (!cancelled) setOutcome({ attempt, data, error: null, status: 0 })
        },
        (cause: unknown) => {
          if (cancelled) return
          const status = cause instanceof RequestRefused ? cause.status : 0
          setOutcome({ attempt, data: null, error: failureText(cause), status })
        },
      )
    return () => {
      cancelled = true
    }
  }, [path, parse, attempt])

  const stale = outcome.attempt !== attempt
  return {
    data: outcome.data,
    error: stale ? null : outcome.error,
    status: stale ? 0 : outcome.status,
    reload: useCallback(() => setAttempt((n) => n + 1), []),
    update: useCallback(
      (change: (data: T) => T) => setOutcome((o) => (o.data === null ? o : { ...o, data: change(o.data) })),
      [],
    ),
  }
}

export function useQuerySets(): Read<QuerySet[]> {
  return useRead(querySetsPath, parseQuerySets)
}

export function useQueryCatalog(): Read<Catalog> {
  return useRead(`${querySetsPath}/kinds`, parseCatalog)
}

const setPath = (id: string) => `${querySetsPath}/${encodeURIComponent(id)}`

export async function readQuerySet(id: string): Promise<QuerySet> {
  return parseQuerySet(await send(setPath(id)))
}

/** Creates a set, or replaces the set of `target` made from its version. */
export async function saveQuerySet(draft: QuerySetDraft, target: { id: string; version: number } | null): Promise<QuerySet> {
  const body = {
    ...(target === null && draft.tenantId.trim() !== '' ? { tenant_id: draft.tenantId.trim() } : {}),
    name: draft.name.trim(),
    description: draft.description.trim(),
    fact_kinds: draft.factKinds,
    tables: draft.tables,
    allow_raw: draft.allowRaw,
    ...(target === null ? {} : { version: target.version }),
  }
  const data = await send(target === null ? querySetsPath : setPath(target.id), {
    method: target === null ? 'POST' : 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return parseQuerySet(data)
}

export async function deleteQuerySet(id: string): Promise<void> {
  await send(setPath(id), { method: 'DELETE' })
}
