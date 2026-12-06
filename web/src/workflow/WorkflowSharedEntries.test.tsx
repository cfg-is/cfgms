// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Workflow list and drawer — origins, shared (read-only) entries and the Run in
 * select fed by the tenant list (Issue #6490). The fetch boundary is stubbed and
 * routed by method and URL.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import { TenantScopeProvider } from '../shell/TenantScopeContext.tsx'
import WorkflowListView from './WorkflowListView.tsx'
import { withSessionProbe } from '../test/sessionProbe.ts'

const fetchMock = vi.fn<typeof fetch>()
let calls: string[] = []
let workflows: object[] = []
let tenants: object[] = []
let tenantsStatus = 200

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function urlOf(input: Parameters<typeof fetch>[0]): string {
  return typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
}

beforeEach(() => {
  calls = []
  workflows = []
  tenants = []
  tenantsStatus = 200
  fetchMock.mockReset()
  fetchMock.mockImplementation((input, init) => {
    const url = urlOf(input)
    const method = (init?.method ?? 'GET').toUpperCase()
    calls.push(`${method} ${url}`)
    if (url === '/api/v1/workflows' && method === 'GET') return Promise.resolve(json(200, { workflows }))
    if (url === '/api/v1/tenants') {
      return Promise.resolve(tenantsStatus === 200 ? json(200, { data: tenants }) : json(tenantsStatus, {}))
    }
    if (url.startsWith('/api/v1/tenants/')) return Promise.resolve(json(404, {}))
    if (method === 'POST' && url === '/api/v1/workflows') {
      const body = JSON.parse(String(init?.body)) as { name: string }
      workflows = [...workflows, wf(body.name, { origin_tenant: 'msp-a' })]
      return Promise.resolve(json(201, {}))
    }
    if (/\/executions/.test(url)) return Promise.resolve(json(200, { executions: [] }))
    return Promise.resolve(json(404, {}))
  })
  vi.stubGlobal('fetch', withSessionProbe(fetchMock))
})

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
})

function wf(name: string, extra: Record<string, unknown> = {}) {
  return {
    name,
    description: `${name} description`,
    version: '1.0.0',
    steps: [{ name: 's1', type: 'script', config: {} }],
    semantic_version: { major: 1, minor: 0, patch: 0, pre_release: '', build_meta: '' },
    trigger_count: 1,
    enabled_trigger_count: 1,
    ...extra,
  }
}

const SHARED_FROM_ABOVE = {
  version: '1.2.0',
  origin_tenant: 'msp-a',
  inherited: true,
  shared_version: '1.2.0',
  read_only: true,
}

function tenant(id: string, parent: string) {
  return { id, name: `Name ${id}`, parent_id: parent, status: 'active' }
}

function renderList(rootPath = 'msp-a') {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <TenantScopeProvider rootPath={rootPath}>
          <WorkflowListView />
        </TenantScopeProvider>
      </AuthProvider>
    </MemoryRouter>,
  )
}

function rowOf(name: string, index = 0) {
  const rows = screen.getAllByTestId('workflow-row').filter((r) => within(r).queryByText(name))
  return rows.at(index)!
}

describe('list — origin column', () => {
  it('an own entry shows no origin', async () => {
    workflows = [wf('own')]
    renderList()
    await screen.findByTestId('workflow-table')
    expect(screen.getByRole('columnheader', { name: 'Origin' })).toBeInTheDocument()
    expect(within(rowOf('own')).getByTestId('workflow-origin')).toHaveTextContent('—')
  })

  it('an entry an ancestor shares reads "Shared by <tenant> · v<version> · read-only"', async () => {
    workflows = [wf('patch', SHARED_FROM_ABOVE)]
    renderList('client-1')
    await screen.findByTestId('workflow-table')
    expect(within(rowOf('patch')).getByTestId('workflow-origin')).toHaveTextContent(
      'Shared by msp-a · v1.2.0 · read-only',
    )
  })

  it('the owner entry reads "Shared with tenants below · v<version>"', async () => {
    workflows = [wf('patch', { shared: { version: '1.1.0', shared_by: 'acct-1', shared_at: '2026-12-05T12:00:00Z' } })]
    renderList()
    await screen.findByTestId('workflow-table')
    expect(within(rowOf('patch')).getByTestId('workflow-origin')).toHaveTextContent('Shared with tenants below · v1.1.0')
  })

  it('a name held twice lists two rows, the own one marked only by its holder, not as shared', async () => {
    workflows = [wf('patch', { origin_tenant: 'client-1' }), wf('patch', SHARED_FROM_ABOVE)]
    renderList('client-1')
    await screen.findByTestId('workflow-table')
    expect(screen.getAllByTestId('workflow-row')).toHaveLength(2)
    expect(within(rowOf('patch', 0)).getByTestId('workflow-origin')).toHaveTextContent('—')
    expect(within(rowOf('patch', 1)).getByTestId('workflow-origin')).toHaveTextContent('Shared by msp-a')
    expect(screen.getByTestId('workflow-count')).toHaveTextContent('2 workflows')
  })
})

describe('list — read-only entries expose no write controls', () => {
  it('the row of a shared entry has no enable switch and no delete button; an own row keeps both', async () => {
    workflows = [wf('patch', { origin_tenant: 'client-1' }), wf('patch', SHARED_FROM_ABOVE)]
    renderList('client-1')
    await screen.findByTestId('workflow-table')
    const own = rowOf('patch', 0)
    const shared = rowOf('patch', 1)
    expect(within(own).getByRole('switch')).toBeInTheDocument()
    expect(within(own).getByRole('button', { name: 'Delete' })).toBeInTheDocument()
    expect(within(shared).queryByRole('switch')).not.toBeInTheDocument()
    expect(within(shared).queryByRole('button')).not.toBeInTheDocument()
  })

  it('the drawer of a shared entry offers Run and history only', async () => {
    workflows = [wf('patch', SHARED_FROM_ABOVE)]
    renderList('client-1')
    await screen.findByTestId('workflow-table')
    fireEvent.click(rowOf('patch'))
    const drawer = await screen.findByTestId('workflow-drawer')
    expect(within(drawer).queryByRole('button', { name: /open builder/i })).not.toBeInTheDocument()
    expect(within(drawer).queryByRole('tab', { name: 'Schedule' })).not.toBeInTheDocument()
    expect(within(drawer).queryByRole('tab', { name: 'Steps' })).not.toBeInTheDocument()
    expect(within(drawer).getByRole('tab', { name: 'Run' })).toBeInTheDocument()
    expect(within(drawer).getByTestId('drawer-origin')).toHaveTextContent('Shared by msp-a · v1.2.0 · read-only')
    expect(await within(drawer).findByTestId('exec-empty')).toBeInTheDocument()
    expect(within(drawer).getByTestId('execute-btn')).toBeEnabled()
    // Neither the drawer header nor the Run tab fetched anything without the holder.
    const execCalls = calls.filter((c) => c.includes('/executions'))
    expect(execCalls.length).toBeGreaterThan(0)
    for (const c of execCalls) expect(c).toBe('GET /api/v1/workflows/patch/executions?origin=msp-a')
  })

  it('the drawer of an own entry keeps the builder link, Schedule and Steps, and names its own holder when the name is held twice', async () => {
    workflows = [wf('patch', { origin_tenant: 'client-1' }), wf('patch', SHARED_FROM_ABOVE)]
    renderList('client-1')
    await screen.findByTestId('workflow-table')
    fireEvent.click(rowOf('patch', 0))
    const drawer = await screen.findByTestId('workflow-drawer')
    expect(within(drawer).getByRole('button', { name: /open builder/i })).toBeInTheDocument()
    expect(within(drawer).getByRole('tab', { name: 'Schedule' })).toBeInTheDocument()
    expect(within(drawer).getByRole('tab', { name: 'Steps' })).toBeInTheDocument()
    await within(drawer).findByTestId('exec-empty')
    expect(calls).toContain('GET /api/v1/workflows/patch/executions?origin=client-1')
    expect(calls).not.toContain('GET /api/v1/workflows/patch/executions')
  })

  it('selecting the second row of a name held twice opens that entry, not the first', async () => {
    workflows = [wf('patch', { origin_tenant: 'client-1' }), wf('patch', SHARED_FROM_ABOVE)]
    renderList('client-1')
    await screen.findByTestId('workflow-table')
    fireEvent.click(rowOf('patch', 1))
    const drawer = await screen.findByTestId('workflow-drawer')
    expect(within(drawer).getByTestId('drawer-origin')).toBeInTheDocument()
    fireEvent.click(rowOf('patch', 0))
    await waitFor(() => expect(screen.queryByTestId('drawer-origin')).not.toBeInTheDocument())
    expect(screen.getByTestId('workflow-drawer')).toBeInTheDocument()
  })
})

describe('drawer — Run in select from the tenant list', () => {
  it('is absent when no tenant lies below the caller', async () => {
    workflows = [wf('own')]
    tenants = [tenant('msp-a', 'root'), tenant('msp-b', 'root')]
    renderList()
    await screen.findByTestId('workflow-table')
    fireEvent.click(rowOf('own'))
    await screen.findByTestId('exec-empty')
    expect(calls).toContain('GET /api/v1/tenants')
    expect(screen.queryByRole('combobox', { name: /run in/i })).not.toBeInTheDocument()
  })

  it('offers the tenants below the caller by ID and refetches the history for the chosen one', async () => {
    workflows = [wf('own')]
    tenants = [tenant('root', ''), tenant('msp-a', 'root'), tenant('client-1', 'msp-a'), tenant('msp-b', 'root'), tenant('client-9', 'msp-b')]
    renderList()
    await screen.findByTestId('workflow-table')
    fireEvent.click(rowOf('own'))
    const select = await screen.findByRole('combobox', { name: /run in/i })
    expect(within(select).getAllByRole('option').map((o) => [o.textContent, (o as HTMLOptionElement).value])).toEqual([
      ['Name msp-a (msp-a) — your tenant', ''],
      ['Name client-1 (client-1)', 'tenant:client-1'],
      ['All client tenants', 'mode:all'],
      ['Chosen tenants…', 'mode:chosen'],
    ])
    fireEvent.change(select, { target: { value: 'tenant:client-1' } })
    await waitFor(() =>
      expect(calls).toContain('GET /api/v1/workflows/own/executions?tenant=client-1&origin=msp-a'),
    )
  })

  it('offers no select to a caller whose own tenant is the root tenant, and fetches no deletion state', async () => {
    workflows = [wf('own')]
    tenants = [{ ...tenant('root', ''), status: 'suspended', directly_suspended: true }, tenant('msp-a', 'root')]
    renderList('root')
    await screen.findByTestId('workflow-table')
    fireEvent.click(rowOf('own'))
    await screen.findByTestId('exec-empty')
    expect(screen.queryByRole('combobox', { name: /run in/i })).not.toBeInTheDocument()
    expect(calls.filter((c) => c.startsWith('GET /api/v1/tenants/'))).toEqual([])
  })

  it('does not fetch tenants for a root-scoped caller', async () => {
    workflows = [wf('own')]
    renderList('')
    await screen.findByTestId('workflow-table')
    fireEvent.click(rowOf('own'))
    await screen.findByTestId('exec-empty')
    expect(calls).not.toContain('GET /api/v1/tenants')
    expect(screen.queryByRole('combobox', { name: /run in/i })).not.toBeInTheDocument()
  })

  it('fetches tenants only once the drawer shows the Run tab, and without per-tenant follow-ups', async () => {
    workflows = [wf('own')]
    tenants = [
      tenant('msp-a', 'root'),
      { ...tenant('client-1', 'msp-a'), status: 'active', directly_suspended: true },
    ]
    renderList()
    await screen.findByTestId('workflow-table')
    expect(calls.filter((c) => c.includes('/api/v1/tenants'))).toEqual([])
    fireEvent.click(rowOf('own'))
    await screen.findByRole('combobox', { name: /run in/i })
    expect(calls.filter((c) => c.includes('/api/v1/tenants'))).toEqual(['GET /api/v1/tenants'])
  })

  it('shows a one-line notice in place of the select when the tenants cannot be listed', async () => {
    workflows = [wf('own')]
    tenantsStatus = 500
    renderList()
    await screen.findByTestId('workflow-table')
    fireEvent.click(rowOf('own'))
    expect(await screen.findByTestId('run-in-unavailable')).toHaveTextContent(/could not be listed/)
    expect(screen.queryByRole('combobox', { name: /run in/i })).not.toBeInTheDocument()
    expect(screen.getByTestId('execute-btn')).toBeEnabled()
  })

  it('a read-only entry and an entry held by another tenant get no run-across-tenants choices', async () => {
    workflows = [wf('patch', SHARED_FROM_ABOVE), wf('own')]
    tenants = [tenant('root', ''), tenant('msp-a', 'root'), tenant('client-1', 'msp-a')]
    renderList('msp-a')
    await screen.findByTestId('workflow-table')
    fireEvent.click(rowOf('patch'))
    const select = await screen.findByRole('combobox', { name: /run in/i })
    expect(within(select).queryByRole('option', { name: 'All client tenants' })).not.toBeInTheDocument()
    expect(within(select).queryByRole('option', { name: /chosen tenants/i })).not.toBeInTheDocument()
    fireEvent.click(rowOf('own'))
    const own = await screen.findByRole('combobox', { name: /run in/i })
    expect(within(own).getByRole('option', { name: 'All client tenants' })).toBeInTheDocument()
  })

  it('a read-only entry with no steps does not point at the Steps tab', async () => {
    workflows = [wf('patch', { ...SHARED_FROM_ABOVE, steps: [] })]
    renderList('client-1')
    await screen.findByTestId('workflow-table')
    fireEvent.click(rowOf('patch'))
    fireEvent.click(await screen.findByRole('tab', { name: 'What it does' }))
    const empty = await screen.findByTestId('preview-empty')
    expect(empty).toHaveTextContent('This shared workflow has no steps.')
    expect(empty).not.toHaveTextContent(/steps tab/i)
  })
})

describe('list — a created workflow opens its own entry', () => {
  it('opens the new own entry, not the shared one, when a parent shares the same name', async () => {
    workflows = [wf('patch', SHARED_FROM_ABOVE)]
    renderList('client-1')
    await screen.findByTestId('workflow-table')
    fireEvent.click(screen.getByTestId('new-workflow-btn'))
    fireEvent.change(await screen.findByTestId('new-wf-name'), { target: { value: 'patch' } })
    fireEvent.change(screen.getByTestId('new-wf-step-name'), { target: { value: 's1' } })
    fireEvent.click(screen.getByTestId('new-wf-submit'))
    const drawer = await screen.findByTestId('workflow-drawer')
    // The own entry names its holder (the tenant) and has the builder link; the shared one has neither.
    await waitFor(() => expect(within(drawer).getByRole('button', { name: /open builder/i })).toBeInTheDocument())
    expect(within(drawer).queryByTestId('drawer-origin')).not.toBeInTheDocument()
    expect(screen.getAllByTestId('workflow-row')).toHaveLength(2)
  })
})
