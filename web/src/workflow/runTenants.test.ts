// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { describe, expect, it } from 'vitest'
import { parseTenantInfo, type TenantInfo } from '../tenants/useTenants.ts'
import {
  decodeRunIn,
  encodeRunIn,
  offeredRunIn,
  offeredTenants,
  ownTenantLabel,
  pruneSelection,
  tenantLabel,
  tenantsBelow,
  type RunInChoice,
} from './runTenants.ts'

function tenant(id: string, parent: string, extra: Record<string, unknown> = {}): TenantInfo {
  const t = parseTenantInfo({ id, name: `Name ${id}`, parent_id: parent, status: 'active', ...extra })
  if (t === null) throw new Error('fixture')
  return t
}

const TREE = [
  tenant('root', ''),
  tenant('msp-a', 'root'),
  tenant('client-1', 'msp-a'),
  tenant('client-2', 'msp-a'),
  tenant('site-1', 'client-1'),
  tenant('msp-b', 'root'),
  tenant('client-3', 'msp-b'),
]

describe('tenantsBelow', () => {
  it('lists every descendant of the caller tenant as "name (id)", sorted by name then id, and not the caller or siblings', () => {
    expect(tenantsBelow(TREE, 'msp-a')).toEqual([
      { id: 'client-1', label: 'Name client-1 (client-1)', parentId: 'msp-a' },
      { id: 'client-2', label: 'Name client-2 (client-2)', parentId: 'msp-a' },
      { id: 'site-1', label: 'Name site-1 (site-1)', parentId: 'client-1' },
    ])
  })

  it('sorts by name first and by id when names repeat', () => {
    const tree = [
      tenant('own', 'root'),
      tenant('z-1', 'own', { name: 'Acme' }),
      tenant('a-2', 'own', { name: 'Beta' }),
      tenant('a-1', 'own', { name: 'Beta' }),
    ]
    expect(tenantsBelow(tree, 'own').map((o) => o.id)).toEqual(['z-1', 'a-1', 'a-2'])
    expect(tenantsBelow(tree, 'own').map((o) => o.label)).toEqual(['Acme (z-1)', 'Beta (a-1)', 'Beta (a-2)'])
  })

  it('is empty for a tenant with nothing below it', () => {
    expect(tenantsBelow(TREE, 'site-1')).toEqual([])
    expect(tenantsBelow([], 'msp-a')).toEqual([])
  })

  it('offers nothing to a root-scoped caller, to a caller whose own tenant is the root tenant, or when the own tenant is not listed', () => {
    expect(tenantsBelow(TREE, '')).toEqual([])
    expect(tenantsBelow(TREE, 'root')).toEqual([])
    expect(tenantsBelow(TREE, 'unknown')).toEqual([])
  })

  it('leaves out suspended tenants and walled-off rows but still walks past them', () => {
    const tree = [
      tenant('msp-a', 'root'),
      tenant('client-1', 'msp-a', { status: 'suspended' }),
      tenant('site-1', 'client-1'),
      tenant('client-2', 'msp-a', { boundary: true }),
    ]
    expect(tenantsBelow(tree, 'msp-a').map((o) => o.id)).toEqual(['site-1'])
  })

  it('falls back to the ID when a tenant has no name and survives a parent cycle', () => {
    const tree = [tenant('a', 'b', { name: '' }), tenant('b', 'a')]
    expect(tenantsBelow(tree, 'a').map((o) => o.id)).toEqual(['b'])
    const tree2 = [tenant('own', 'root'), tenant('x', 'own', { name: '' }), tenant('y', 'x'), tenant('x2', 'y')]
    expect(tenantsBelow(tree2, 'own').map((o) => o.label)).toEqual(['x', 'Name x2 (x2)', 'Name y (y)'])
    const cyc = [tenant('own', 'root'), tenant('p', 'own'), tenant('q', 'p')]
    cyc[1] = tenant('p', 'q')
    expect(tenantsBelow(cyc, 'own')).toEqual([])
  })
})

describe('ownTenantLabel and tenantLabel', () => {
  it('names the own tenant, or falls back', () => {
    expect(ownTenantLabel(TREE, 'msp-a')).toBe('Name msp-a (msp-a) — your tenant')
    expect(ownTenantLabel([], 'msp-a')).toBe('msp-a — your tenant')
    expect(ownTenantLabel([], '')).toBe('Your tenant')
  })

  it('labels a tenant "name (id)" and an unknown one by its id', () => {
    expect(tenantLabel(TREE, 'client-1')).toBe('Name client-1 (client-1)')
    expect(tenantLabel(TREE, 'gone')).toBe('gone')
  })
})

describe('Run in select values', () => {
  it('keeps tenant IDs and modes in disjoint namespaces, whatever the tenant ID looks like', () => {
    for (const id of ['client-1', '*all', '*chosen', 'mode:all', 'mode:chosen', 'tenant:x', 'client 2/x']) {
      const value = encodeRunIn({ kind: 'tenant', id })
      expect(value.startsWith('tenant:')).toBe(true)
      expect(decodeRunIn(value)).toEqual({ kind: 'tenant', id })
    }
    expect(encodeRunIn({ kind: 'all' })).toBe('mode:all')
    expect(encodeRunIn({ kind: 'chosen' })).toBe('mode:chosen')
    expect(encodeRunIn({ kind: 'own' })).toBe('')
    expect(decodeRunIn('mode:all')).toEqual({ kind: 'all' })
    expect(decodeRunIn('mode:chosen')).toEqual({ kind: 'chosen' })
    expect(decodeRunIn('')).toEqual({ kind: 'own' })
    // A bare value is never read as a tenant or a mode.
    expect(decodeRunIn('client-1')).toEqual({ kind: 'own' })
    expect(decodeRunIn('*all')).toEqual({ kind: 'own' })
    expect(decodeRunIn('tenant:')).toEqual({ kind: 'own' })
  })

  const OPTS = [
    { id: 'client-1', label: 'C1', parentId: 'msp-a' },
    { id: 'client-2', label: 'C2', parentId: 'msp-a' },
  ]

  it('falls back to the own tenant for a tenant no longer offered, and for a mode without fan-out', () => {
    const t: RunInChoice = { kind: 'tenant', id: 'client-2' }
    expect(offeredRunIn(t, OPTS, true)).toEqual(t)
    expect(offeredRunIn(t, OPTS.slice(0, 1), true)).toEqual({ kind: 'own' })
    expect(offeredRunIn({ kind: 'all' }, OPTS, true)).toEqual({ kind: 'all' })
    expect(offeredRunIn({ kind: 'chosen' }, OPTS, false)).toEqual({ kind: 'own' })
  })

  it('keeps only the chosen tenants still offered, in the order chosen', () => {
    expect(offeredTenants(['client-2', 'gone', 'client-1'], OPTS)).toEqual(['client-2', 'client-1'])
    expect(offeredTenants(['gone'], OPTS)).toEqual([])
  })

  it('pruneSelection drops what left the list from the stored selection and says what it dropped', () => {
    expect(pruneSelection({ kind: 'tenant', id: 'gone' }, [], OPTS, true)).toEqual({
      choice: { kind: 'own' },
      chosen: [],
      removedTenant: 'gone',
      removedChosen: 0,
      modeLost: false,
    })
    expect(pruneSelection({ kind: 'chosen' }, ['client-1', 'gone', 'gone-2'], OPTS, true)).toMatchObject({
      choice: { kind: 'chosen' },
      chosen: ['client-1'],
      removedChosen: 2,
    })
    expect(pruneSelection({ kind: 'all' }, [], OPTS, false)).toMatchObject({ choice: { kind: 'own' }, modeLost: true })
    expect(pruneSelection({ kind: 'tenant', id: 'client-1' }, ['client-2'], OPTS, true)).toEqual({
      choice: { kind: 'tenant', id: 'client-1' },
      chosen: ['client-2'],
      removedTenant: null,
      removedChosen: 0,
      modeLost: false,
    })
  })
})
