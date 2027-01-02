// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The tenant a run now of a library script runs in (Epic #6900), and the count of
 * the stewards it reaches, shown before the confirm step.
 *
 * The person's own tenant is the default and is sent as no `?tenant=`, as cfg sends
 * `--tenant` only when it is given. A tenant below it is one the console already
 * lists for the person (useTenantList, tenantsBelow: the choices a workflow's
 * "Run in" offers); the run panel sends it as `?tenant=<id>` on the run-workflow
 * read, the sign begin, the execute and the execution read.
 *
 * A run selects devices of its run tenant only (runTenantTargets on the
 * controller), and the steward list answers the person's whole tenant subtree, so
 * the count keeps the stewards whose tenant_id is the run tenant and counts the
 * others as left out. A root-scoped person runs in the root tenant: the single
 * tenant with no parent, as the controller resolves it.
 *
 * The same tenant list gives a schedule or event trigger of the script its "Runs in"
 * choices (ScriptTriggerPanel, TriggerScopeFields): the trigger is set up in the
 * person's own tenant and its scope names where it runs, as with cfg's --scope and
 * --tenants.
 */
import { useMemo } from 'react'
import { apiFetch } from '../api/client.ts'
import { useAuth } from '../auth/AuthContext.tsx'
import { useTenantList, type TenantInfo } from '../tenants/useTenants.ts'
import { ownTenantLabel, tenantLabel, tenantsBelow, type RunTenantOption } from '../workflow/runTenants.ts'

export interface RunTenant {
  /** The tenants below the person's own the run can run in; none when there are none. */
  options: RunTenantOption[]
  /** Label of the person's own tenant. */
  ownLabel: string
  /** The run tenant: '' is the person's own (also when the chosen one is no longer offered). */
  tenant: string
  /** The tenant ID of the stewards the run reaches; null while it is not known. */
  stewardTenant: string | null
  /** True while the person or the tenant list is still being read. */
  loading: boolean
  /**
   * The person is root-scoped or of the root tenant: a trigger runs only in its own tenant
   * (as the workflow drawer decides it for its Schedule tab).
   */
  rootOnly: boolean
  /** The tenant list could not be read. */
  error: string | null
}

/** Why the tenant of the stewards a run reaches is not known. */
export type StewardTenantUnknown = 'list-unreadable' | 'not-in-list'

/** Why stewardTenant is null once the person and the tenant list are read; null while it is known. */
export function stewardTenantUnknown(rt: RunTenant): StewardTenantUnknown | null {
  if (rt.stewardTenant !== null) return null
  return rt.error !== null ? 'list-unreadable' : 'not-in-list'
}

/** The root tenant: the single tenant with no parent; null when the list names no single one. */
function rootTenantId(tenants: TenantInfo[]): string | null {
  const roots = tenants.filter((t) => t.parent_id === '' && !t.boundary)
  return roots.length === 1 ? roots[0]!.id : null
}

/* The signed-in person and the tenant list the console lists for them. */
function useCallerTenants() {
  const { principal } = useAuth()
  const ownId = principal?.tenantId ?? ''
  const { tenants, loading, error } = useTenantList({ enabled: principal !== null, pendingDeletion: false })
  return { principal, ownId, tenants, loading: principal === null || loading, error }
}

/**
 * The person's own tenant, as a label "name (id)": the root tenant for a
 * root-scoped person. The ID alone, or "The root tenant", when the list cannot
 * name it; "Reading…" until the person and the list are read.
 */
export function useOwnTenant(): { label: string; loading: boolean } {
  const { ownId, tenants, loading } = useCallerTenants()
  const id = ownId || rootTenantId(tenants)
  if (loading) return { label: 'Reading…', loading }
  return { label: id ? tenantLabel(tenants, id) : 'The root tenant', loading }
}

/** The run tenant of the choice `chosen` ('' for the person's own tenant). */
export function useRunTenant(chosen: string): RunTenant {
  const { principal, ownId, tenants, loading, error } = useCallerTenants()
  const options = useMemo(() => tenantsBelow(tenants, ownId), [tenants, ownId])
  const tenant = options.some((o) => o.id === chosen) ? chosen : ''
  let stewardTenant: string | null = null
  if (principal !== null) stewardTenant = tenant || ownId || rootTenantId(tenants)
  const own = tenants.find((t) => t.id === ownId)
  return {
    options,
    ownLabel: ownTenantLabel(tenants, ownId),
    tenant,
    stewardTenant,
    loading,
    rootOnly: ownId === '' || (own !== undefined && own.parent_id === ''),
    error,
  }
}

export interface RunTenantCount {
  /** Matched stewards of the run tenant: the ones the run reaches. */
  inTenant: number
  /** Matched stewards of other tenants, left out of the run. */
  otherTenants: number
}

const COUNT_PAGE = 500

/** The tenant_id of each steward of one steward-list page, and the list's total. */
function readPage(body: unknown): { tenants: string[]; total: number } {
  const data = (body as Record<string, unknown> | null)?.data as Record<string, unknown> | undefined
  if (!Array.isArray(data?.stewards) || typeof data.total !== 'number') {
    throw new Error('Fleet query failed — unexpected response shape')
  }
  const tenants = data.stewards.map((s: unknown) => {
    const id = (s as Record<string, unknown> | null)?.tenant_id
    return typeof id === 'string' ? id : ''
  })
  return { tenants, total: data.total }
}

/**
 * Counts the stewards `selector` matches, split into those of `stewardTenant` and
 * those of other tenants. 'refused' when the person may not list stewards (403).
 * An aborted signal stops the reads: no further page is asked for.
 */
export async function countRunTenantStewards(
  selector: string,
  stewardTenant: string,
  signal?: AbortSignal,
): Promise<RunTenantCount | 'refused'> {
  const count: RunTenantCount = { inTenant: 0, otherTenants: 0 }
  let offset = 0
  for (;;) {
    signal?.throwIfAborted()
    const qp = new URLSearchParams({ limit: String(COUNT_PAGE), offset: String(offset), q: selector })
    const response = await apiFetch(`/api/v1/stewards?${qp.toString()}`, { signal })
    if (response.status === 403) return 'refused'
    if (!response.ok) throw new Error(`Fleet query failed — ${response.status}`)
    const page = readPage(await response.json().catch(() => null))
    for (const t of page.tenants) {
      if (t === stewardTenant) count.inTenant++
      else count.otherTenants++
    }
    offset += page.tenants.length
    if (page.tenants.length === 0 || offset >= page.total) return count
  }
}

/**
 * The number of stewards `selector` matches, of every tenant the steward list answers,
 * read from the total of one page of one steward: an inline command runs on every match.
 * 'refused' when the person may not list stewards (403).
 */
export async function countMatchedStewards(selector: string, signal?: AbortSignal): Promise<number | 'refused'> {
  const qp = new URLSearchParams({ limit: '1', q: selector })
  const response = await apiFetch(`/api/v1/stewards?${qp.toString()}`, { signal })
  if (response.status === 403) return 'refused'
  if (!response.ok) throw new Error(`Fleet query failed — ${response.status}`)
  return readPage(await response.json().catch(() => null)).total
}

/*
 * A bare token shaped like a steward ID is an id: term, as the controller's selector
 * reads it (stewardIDPattern in features/controller/fleet/selector/selector.go).
 */
function isStewardId(token: string): boolean {
  if (!token.startsWith('steward-')) return false
  const parts = token.slice('steward-'.length).split('-')
  return parts.length <= 2 && parts.every((p) => /^[0-9a-f]+$/.test(p))
}

/* The selector after a leading <tenant-path>/ prefix, as the controller's extractTenantPrefix strips it. */
function withoutTenantPrefix(expr: string): string {
  let splitAt = -1
  for (let i = 0; i < expr.length; i++) {
    const ch = expr.charAt(i)
    if (ch !== '/' && ch !== '\\') continue
    const left = expr.slice(0, i)
    if (left !== '' && !/[: \t]/.test(left)) splitAt = i
  }
  return splitAt < 0 ? expr : expr.slice(splitAt + 1)
}

/* The end of the value that starts at expr[i]: past its closing quote, or at the next space. */
function valueEnd(expr: string, i: number): number {
  if (expr.charAt(i) === '"') {
    const close = expr.indexOf('"', i + 1)
    return close < 0 ? expr.length : close + 1
  }
  const space = expr.indexOf(' ', i)
  return space < 0 ? expr.length : space
}

/**
 * Whether `selector` names devices by ID: an id: term or a bare steward ID, read with
 * the controller's selector grammar (features/controller/fleet/selector Parse: terms
 * split on spaces, the first colon ends the key, a quoted value may hold spaces). The
 * controller refuses a library run whose selector names a device that is not one of
 * the run tenant's (runTenantTargets), so such a device is not left out of the run.
 */
export function selectorNamesStewards(selector: string): boolean {
  const expr = withoutTenantPrefix(selector.trim())
  let i = 0
  while (i < expr.length) {
    if (expr.charAt(i) === ' ') {
      i++
      continue
    }
    const colon = expr.indexOf(':', i)
    const space = expr.indexOf(' ', i)
    if (colon < 0 || (space >= 0 && space < colon)) {
      const end = space < 0 ? expr.length : space
      if (isStewardId(expr.slice(i, end))) return true
      i = end
      continue
    }
    if (expr.slice(i, colon) === 'id') return true
    i = valueEnd(expr, colon + 1)
  }
  return false
}
