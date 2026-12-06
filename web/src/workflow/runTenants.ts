// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The tenants a workflow can be run in (Issue #6490): the tenants below the
 * caller's own, from the tenant list the console already fetches
 * (GET /api/v1/tenants, useTenantList). The API takes the tenant ID in
 * `?tenant=`; TenantInfo.id is that ID and TenantInfo.parent_id builds the
 * tree, so no path is mapped. The caller's own tenant is the signed-in
 * principal's tenant ID (TenantScopeContext rootPath); it is the default and
 * is sent as no `tenant` parameter at all.
 *
 * A tenant the caller cannot open (a walled-off MSP row, `accessible: false`)
 * and a tenant that is not active are not offered. The server still decides
 * (404 TENANT_NOT_FOUND, a tenant crossing challenge); this only avoids
 * offering choices known to be refused.
 */
import type { TenantInfo } from '../tenants/useTenants.ts'

/*
 * Most tenants one run across tenants takes: the controller refuses more with 400
 * INVALID_FANOUT_TARGETS. Mirrors workflow.MaxRunFanoutTargets (features/workflow/run_fanout.go).
 */
export const MAX_FANOUT_TARGETS = 200

export interface RunTenantOption {
  id: string
  label: string
  /** Parent tenant ID: a direct child of the caller's tenant is an "all client tenants" target. */
  parentId: string
}

/* "name (id)": the name alone can repeat across tenants, the ID cannot. */
export function tenantLabel(tenants: TenantInfo[], id: string): string {
  const t = tenants.find((x) => x.id === id)
  return t !== undefined && t.name !== '' ? `${t.name} (${id})` : id
}

function option(t: TenantInfo): RunTenantOption {
  return { id: t.id, label: tenantLabel([t], t.id), parentId: t.parent_id }
}

function byNameThenId(a: TenantInfo, b: TenantInfo): number {
  return a.name.localeCompare(b.name) || a.id.localeCompare(b.id)
}

/*

 * (`ownId` empty) or whose own tenant is the root tenant (it has no parent, or is
 * not in the list so that is not known) gets none: the API resolves a name in the
 * target tenant only for them and needs a tenant crossing per MSP, so a select
 * would offer tenants where the workflow does not exist and raise crossing
 * prompts. They run in their own tenant.
 */
export function tenantsBelow(tenants: TenantInfo[], ownId: string): RunTenantOption[] {
  if (ownId === '') return []
  const own = tenants.find((t) => t.id === ownId)
  if (own === undefined || own.parent_id === '') return []
  const usable = (t: TenantInfo) => t.accessible && !t.boundary && t.status === 'active'
  const childrenOf = new Map<string, TenantInfo[]>()
  for (const t of tenants) {
    childrenOf.set(t.parent_id, [...(childrenOf.get(t.parent_id) ?? []), t])
  }
  const below: TenantInfo[] = []
  const seen = new Set<string>([ownId])
  let level = [ownId]
  while (level.length > 0) {
    const next: string[] = []
    for (const parent of level) {
      for (const child of childrenOf.get(parent) ?? []) {
        if (seen.has(child.id)) continue
        seen.add(child.id)
        next.push(child.id)
        if (usable(child)) below.push(child)
      }
    }
    level = next
  }
  return below.sort(byNameThenId).map(option)
}

/* Label of the caller's own tenant in the "Run in" select. */
export function ownTenantLabel(tenants: TenantInfo[], ownId: string): string {
  return ownId !== '' ? `${tenantLabel(tenants, ownId)} — your tenant` : 'Your tenant'
}

/*
 * What the "Run in" select names. Its option values live in two disjoint namespaces by
 * construction: a tenant is always `tenant:<id>`, a mode is `mode:all` or `mode:chosen`,
 * and the caller's own tenant is the empty value. No tenant ID can collide with a mode.
 */
export type RunInChoice =
  | { kind: 'own' }
  | { kind: 'tenant'; id: string }
  | { kind: 'all' }
  | { kind: 'chosen' }

const TENANT_PREFIX = 'tenant:'
const MODE_ALL = 'mode:all'
const MODE_CHOSEN = 'mode:chosen'

/* The select value of a choice. */
export function encodeRunIn(choice: RunInChoice): string {
  switch (choice.kind) {
    case 'tenant':
      return choice.id === '' ? '' : `${TENANT_PREFIX}${choice.id}`
    case 'all':
      return MODE_ALL
    case 'chosen':
      return MODE_CHOSEN
    default:
      return ''
  }
}

/* The choice a select value names; anything unknown is the caller's own tenant. */
export function decodeRunIn(value: string): RunInChoice {
  if (value.startsWith(TENANT_PREFIX)) {
    const id = value.slice(TENANT_PREFIX.length)
    return id === '' ? { kind: 'own' } : { kind: 'tenant', id }
  }
  if (value === MODE_ALL) return { kind: 'all' }
  if (value === MODE_CHOSEN) return { kind: 'chosen' }
  return { kind: 'own' }
}

/*
 * The choice that still applies to the current options: a tenant no longer offered falls
 * back to the caller's own tenant, and a mode needs a run across tenants to be offered.
 */
export function offeredRunIn(choice: RunInChoice, options: RunTenantOption[], canFanout: boolean): RunInChoice {
  if (choice.kind === 'tenant') return options.some((o) => o.id === choice.id) ? choice : { kind: 'own' }
  if (choice.kind === 'all' || choice.kind === 'chosen') return canFanout ? choice : { kind: 'own' }
  return choice
}

/* The chosen tenant IDs that are still offered, in the order they were chosen. */
export function offeredTenants(chosen: string[], options: RunTenantOption[]): string[] {
  const offered = new Set(options.map((o) => o.id))
  return chosen.filter((id) => offered.has(id))
}

/*
 * The selection after the tenant list changed: a single tenant no longer offered becomes
 * the caller's own tenant, a mode no longer offered too, and chosen tenants no longer
 * offered are dropped from the stored selection (so they do not come back ticked when
 * the tenant returns). Says what was dropped, for the notice.
 */
export function pruneSelection(
  choice: RunInChoice,
  chosen: string[],
  options: RunTenantOption[],
  canFanout: boolean,
): { choice: RunInChoice; chosen: string[]; removedTenant: string | null; removedChosen: number; modeLost: boolean } {
  const kept = offeredTenants(chosen, options)
  const next = offeredRunIn(choice, options, canFanout)
  return {
    choice: next,
    chosen: kept,
    removedTenant: choice.kind === 'tenant' && next.kind === 'own' ? choice.id : null,
    removedChosen: choice.kind === 'chosen' && next.kind === 'chosen' ? chosen.length - kept.length : 0,
    modeLost: (choice.kind === 'all' || choice.kind === 'chosen') && next.kind === 'own',
  }
}
