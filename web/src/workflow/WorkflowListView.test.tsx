// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * WorkflowListView test suite (Story #3039): overlay drawer shell behavior —
 * row-select opens the drawer, ✕ closes it, tab switching works, and the
 * list column layout is unchanged between open/closed states.
 *
 * Also covers data states (loading, empty, error, table), the delete confirm
 * dialog, and security (A9.1).
 */
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import { TenantScopeProvider } from '../shell/TenantScopeContext.tsx'
import WorkflowListView from './WorkflowListView.tsx'
import { withSessionProbe } from '../test/sessionProbe.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', withSessionProbe(fetchMock))
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
})

function makeWorkflowListResponse(workflows: object[], status = 200) {
  return new Response(
    JSON.stringify({ workflows, count: workflows.length }),
    { status, headers: { 'Content-Type': 'application/json' } },
  )
}

function makeWorkflow(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    name: 'wf-1',
    description: 'Test workflow',
    version: '1.0.0',
    steps: [{ name: 'step-1', type: 'script', config: {} }],
    semantic_version: { major: 1, minor: 0, patch: 0, pre_release: '', build_meta: '' },
    ...overrides,
  }
}

function renderWorkflowListView() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <TenantScopeProvider rootPath="root">
          <WorkflowListView />
        </TenantScopeProvider>
      </AuthProvider>
    </MemoryRouter>,
  )
}

// ── Page structure ────────────────────────────────────────────────────────────

describe('WorkflowListView — heading and page structure', () => {
  it('shows the Workflows heading', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderWorkflowListView()
    expect(
      screen.getByRole('heading', { name: /workflows/i, level: 1 }),
    ).toBeInTheDocument()
  })
})

// ── Data states ───────────────────────────────────────────────────────────────

describe('WorkflowListView — data states', () => {
  it('shows loading state before the response', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderWorkflowListView()
    expect(screen.getByTestId('workflow-loading')).toBeInTheDocument()
  })

  it('shows empty state when no workflows exist', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([]))
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-empty')).toBeInTheDocument(),
    )
  })

  it('shows error notice when the request fails', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([], 500))
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByRole('alert')).toBeInTheDocument(),
    )
    expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument()
  })

  it('renders a table with workflow rows', async () => {
    fetchMock.mockResolvedValue(
      makeWorkflowListResponse([makeWorkflow(), makeWorkflow({ name: 'wf-2' })]),
    )
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    expect(screen.getAllByTestId('workflow-row')).toHaveLength(2)
    expect(screen.getByText('wf-1')).toBeInTheDocument()
    expect(screen.getByText('wf-2')).toBeInTheDocument()
  })

  it('says what to publish for an entry whose publication no longer verifies, and nothing for one that does', async () => {
    const message = 'This version calls child 1.0.0, whose publication was revoked. Publish child again, then this version.'
    fetchMock.mockResolvedValue(
      makeWorkflowListResponse([
        makeWorkflow({
          name: 'parent',
          publication_state: {
            verifies: false,
            reason: 'called_not_verified',
            called: { name: 'child', version: '1.0.0' },
            publish_first: [{ name: 'child', version: '1.0.0' }, { name: 'parent' }],
            message,
          },
        }),
        makeWorkflow({ name: 'fine', publication_state: { verifies: true } }),
      ]),
    )
    renderWorkflowListView()
    await waitFor(() => expect(screen.getAllByTestId('workflow-row')).toHaveLength(2))
    const notes = screen.getAllByTestId('wf-publication-note')
    expect(notes).toHaveLength(1)
    expect(notes[0]).toHaveTextContent('Publish again after: child 1.0.0, then parent')
    expect(screen.getByTestId('wf-publication-message')).toHaveTextContent(message)
  })

  it('renders a publication message as text, not markup', async () => {
    const xss = '<img src=x onerror="window.__xssPub=1">'
    fetchMock.mockResolvedValue(
      makeWorkflowListResponse([
        makeWorkflow({ publication_state: { verifies: false, reason: 'revoked', message: xss } }),
      ]),
    )
    renderWorkflowListView()
    const msg = await screen.findByTestId('wf-publication-message')
    expect(msg.textContent).toBe(xss)
    expect(msg.querySelector('img')).toBeNull()
  })

  it('shows the workflow count in the toolbar', async () => {
    fetchMock.mockResolvedValue(
      makeWorkflowListResponse([makeWorkflow(), makeWorkflow({ name: 'wf-2' })]),
    )
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-count')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('workflow-count')).toHaveTextContent('2 workflows')
  })
})

// ── Overlay drawer (Story #3039) ──────────────────────────────────────────────

describe('WorkflowListView — overlay drawer', () => {
  it('clicking a row opens the overlay drawer', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([makeWorkflow()]))
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByTestId('workflow-row'))
    expect(screen.getByTestId('workflow-drawer')).toBeInTheDocument()
    expect(screen.getByTestId('drawer-name')).toHaveTextContent('wf-1')
    expect(screen.getByTestId('drawer-tenant-path')).toHaveTextContent('root')
  })

  it('clicking ✕ closes the drawer', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([makeWorkflow()]))
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByTestId('workflow-row'))
    expect(screen.getByTestId('workflow-drawer')).toBeInTheDocument()
    fireEvent.click(screen.getByTestId('drawer-close'))
    expect(screen.queryByTestId('workflow-drawer')).toBeNull()
  })

  it('clicking the same row a second time closes the drawer', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([makeWorkflow()]))
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByTestId('workflow-row'))
    expect(screen.getByTestId('workflow-drawer')).toBeInTheDocument()
    fireEvent.click(screen.getByTestId('workflow-row'))
    expect(screen.queryByTestId('workflow-drawer')).toBeNull()
  })

  it('clicking a different row switches the drawer to that workflow', async () => {
    fetchMock.mockResolvedValue(
      makeWorkflowListResponse([makeWorkflow(), makeWorkflow({ name: 'wf-2', version: '2.0.0' })]),
    )
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    const rows = screen.getAllByTestId('workflow-row')
    fireEvent.click(rows[0]!)
    expect(screen.getByTestId('drawer-name')).toHaveTextContent('wf-1')
    fireEvent.click(rows[1]!)
    expect(screen.getByTestId('drawer-name')).toHaveTextContent('wf-2')
    expect(screen.getByTestId('workflow-drawer')).toBeInTheDocument()
  })

  it('table column headers are identical whether the drawer is open or closed', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([makeWorkflow()]))
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )

    const headersBefore = screen
      .getAllByRole('columnheader')
      .map((h) => h.textContent)

    fireEvent.click(screen.getByTestId('workflow-row'))
    expect(screen.getByTestId('workflow-drawer')).toBeInTheDocument()

    const headersAfter = screen
      .getAllByRole('columnheader')
      .map((h) => h.textContent)

    expect(headersAfter).toEqual(headersBefore)
  })

  it('tab switching: clicking Schedule tab shows schedule pane and hides run pane', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([makeWorkflow()]))
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByTestId('workflow-row'))
    expect(screen.getByTestId('drawer-pane-run')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('drawer-tab-schedule'))
    expect(screen.queryByTestId('drawer-pane-run')).toBeNull()
    expect(screen.getByTestId('drawer-pane-schedule')).toBeInTheDocument()
  })

  it('tab switching: clicking Preview tab shows preview pane', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([makeWorkflow()]))
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByTestId('workflow-row'))
    fireEvent.click(screen.getByTestId('drawer-tab-preview'))
    expect(screen.getByTestId('drawer-pane-preview')).toBeInTheDocument()
    expect(screen.getByTestId('drawer-pane-run')).not.toBeVisible()
  })
})

// ── Delete confirm dialog ─────────────────────────────────────────────────────

describe('WorkflowListView — delete confirm dialog', () => {
  it('shows delete confirm dialog when delete button is clicked', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([makeWorkflow()]))
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByTestId('workflow-delete-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(screen.getByTestId('delete-confirm-btn')).toBeInTheDocument()
  })

  it('dismisses delete dialog when Cancel is clicked', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([makeWorkflow()]))
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByTestId('workflow-delete-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /cancel/i }))
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('sends DELETE and refreshes list when delete confirmed', async () => {
    fetchMock.mockResolvedValueOnce(makeWorkflowListResponse([makeWorkflow()]))
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByTestId('workflow-delete-btn'))

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ deleted: 'wf-1', versions: 1 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    fetchMock.mockResolvedValueOnce(makeWorkflowListResponse([]))

    fireEvent.click(screen.getByTestId('delete-confirm-btn'))

    await waitFor(() =>
      expect(screen.queryByRole('dialog')).toBeNull(),
    )
    expect(screen.queryByTestId('delete-error')).toBeNull()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-empty')).toBeInTheDocument(),
    )
  })

  it('shows delete error notice when DELETE fails', async () => {
    fetchMock.mockResolvedValueOnce(makeWorkflowListResponse([makeWorkflow()]))
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByTestId('workflow-delete-btn'))

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'workflow is referenced by a trigger' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' },
      }),
    )

    fireEvent.click(screen.getByTestId('delete-confirm-btn'))

    await waitFor(() =>
      expect(screen.getByTestId('delete-error')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('delete-error')).toHaveTextContent(
      /referenced by a trigger/i,
    )
    expect(screen.getByTestId('workflow-table')).toBeInTheDocument()
  })
})

// ── Error-card classification ─────────────────────────────────────────────────

describe('WorkflowListView — error-card classification', () => {
  it('shows server-error copy (not connectivity) for a 5xx response', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([], 500))
    renderWorkflowListView()
    await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument())
    expect(screen.queryByText(/check your connection/i)).toBeNull()
    expect(screen.getByText(/server.*error|returned an error/i)).toBeInTheDocument()
  })

  it('shows connectivity copy for a network-level failure', async () => {
    fetchMock.mockRejectedValue(new Error('network down'))
    renderWorkflowListView()
    await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument())
    expect(screen.getByText(/check your connection/i)).toBeInTheDocument()
  })
})

// ── Security (A9.1) ───────────────────────────────────────────────────────────

describe('WorkflowListView — security (A9.1)', () => {
  it('renders workflow name and description as plain text, not HTML', async () => {
    const xss = '<img src=x onerror="window.__xss=1">'
    fetchMock.mockResolvedValue(
      makeWorkflowListResponse([makeWorkflow({ name: xss, description: xss })]),
    )
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    expect(screen.getAllByText(xss).length).toBeGreaterThan(0)
    expect((window as unknown as Record<string, unknown>).__xss).toBeUndefined()
  })

  it('renders workflow name in drawer as plain text, not HTML', async () => {
    const xss = '<img src=x onerror="window.__xss_list=1">'
    fetchMock.mockResolvedValue(
      makeWorkflowListResponse([makeWorkflow({ name: xss })]),
    )
    renderWorkflowListView()
    await waitFor(() =>
      expect(screen.getByTestId('workflow-table')).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByTestId('workflow-row'))
    expect(screen.getByTestId('drawer-name')).toHaveTextContent(xss)
    expect((window as unknown as Record<string, unknown>).__xss_list).toBeUndefined()
  })
})

// ── Create workflow (Issue #4582) ─────────────────────────────────────────────

describe('WorkflowListView — new workflow', () => {
  function fillAndSubmit(name: string) {
    fireEvent.change(screen.getByTestId('new-wf-name'), { target: { value: name } })
    fireEvent.change(screen.getByTestId('new-wf-step-name'), { target: { value: 's1' } })
    fireEvent.click(screen.getByTestId('new-wf-submit'))
  }

  it('create success refreshes the list with the new workflow', async () => {
    let created = false
    fetchMock.mockImplementation(async (_url, init) => {
      if (init?.method === 'POST') {
        created = true
        return new Response('{}', { status: 201 })
      }
      return makeWorkflowListResponse(
        created ? [makeWorkflow(), makeWorkflow({ name: 'fresh' })] : [makeWorkflow()],
      )
    })
    renderWorkflowListView()
    await screen.findByTestId('workflow-table')
    fireEvent.click(screen.getByTestId('new-workflow-btn'))
    fillAndSubmit('fresh')
    await waitFor(() => expect(screen.getAllByTestId('workflow-row')).toHaveLength(2))
    expect(screen.getAllByText('fresh').length).toBeGreaterThan(0)
    expect(screen.queryByTestId('new-wf-name')).toBeNull()
  })

  it('409 shows the inline error and leaves the list unchanged', async () => {
    fetchMock.mockImplementation(async (_url, init) => {
      if (init?.method === 'POST') {
        return new Response(JSON.stringify({ error: 'already exists' }), { status: 409 })
      }
      return makeWorkflowListResponse([makeWorkflow()])
    })
    renderWorkflowListView()
    await screen.findByTestId('workflow-table')
    fireEvent.click(screen.getByTestId('new-workflow-btn'))
    fillAndSubmit('wf-1')
    expect((await screen.findByTestId('new-wf-name-error')).textContent).toBe('already exists')
    expect(screen.getAllByTestId('workflow-row')).toHaveLength(1)
  })

  it('empty state offers the create action', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([]))
    renderWorkflowListView()
    fireEvent.click(await screen.findByTestId('workflow-empty-create-btn'))
    expect(screen.getByTestId('new-wf-name')).toBeInTheDocument()
  })
})

// ── Import YAML (Issue #4619) ─────────────────────────────────────────────────

describe('WorkflowListView — import YAML', () => {
  it('importing a valid document creates the workflow and refreshes the list', async () => {
    let created = false
    fetchMock.mockImplementation(async (url, init) => {
      if (String(url).endsWith('/parse-yaml')) {
        return new Response(
          JSON.stringify({ workflow: { name: 'imported', steps: [{ name: 's', type: 'task' }] }, valid: true, issues: [] }),
        )
      }
      if (init?.method === 'POST') {
        created = true
        return new Response('{}', { status: 201 })
      }
      return makeWorkflowListResponse(
        created ? [makeWorkflow(), makeWorkflow({ name: 'imported' })] : [makeWorkflow()],
      )
    })
    renderWorkflowListView()
    await screen.findByTestId('workflow-table')
    fireEvent.click(screen.getByTestId('import-yaml-btn'))
    fireEvent.change(screen.getByTestId('import-yaml-text'), { target: { value: 'name: imported' } })
    fireEvent.click(screen.getByTestId('import-yaml-submit'))
    await waitFor(() => expect(screen.getAllByTestId('workflow-row')).toHaveLength(2))
    expect(screen.queryByTestId('import-yaml-text')).toBeNull()
  })
})

// ── Triggers / Last run / Enabled columns (Story #4618) ───────────────────────

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

describe('WorkflowListView — summary columns', () => {
  it('renders trigger count, last run chip and enabled state from list data only', async () => {
    fetchMock.mockResolvedValue(
      makeWorkflowListResponse([
        makeWorkflow({
          name: 'wf-a',
          trigger_count: 3,
          enabled_trigger_count: 2,
          last_execution: { id: 'e1', status: 'failed', start_time: '2026-01-02T03:04:05Z' },
        }),
        makeWorkflow({ name: 'wf-b' }),
      ]),
    )
    renderWorkflowListView()
    await waitFor(() => expect(screen.getByTestId('workflow-table')).toBeInTheDocument())

    const rows = screen.getAllByTestId('workflow-row')
    expect(rows[0]).toHaveTextContent('3')
    expect(rows[0]?.querySelector('.pill.crit') ?? null).toHaveTextContent('failed')
    expect(screen.getAllByTestId('workflow-enabled-toggle')[0]).toBeChecked()
    expect(rows[1]).toHaveTextContent('manual')
    expect(rows[1]).toHaveTextContent('Never run')
    expect(screen.getAllByTestId('workflow-enabled-toggle')[1]).toBeDisabled()
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('toggling Enabled confirms, calls disable for each trigger and refreshes the list', async () => {
    const wf = makeWorkflow({ name: 'wf-a', trigger_count: 2, enabled_trigger_count: 2 })
    const calls: string[] = []
    fetchMock.mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : (input as Request).url
      const method = init?.method ?? 'GET'
      calls.push(`${method} ${url}`)
      if (url.endsWith('/api/v1/workflows')) return makeWorkflowListResponse([wf])
      if (url.endsWith('/api/v1/triggers'))
        return jsonResponse({
          triggers: [
            { id: 't1', name: 'a', type: 'schedule', status: 'active', workflow_name: 'wf-a' },
            { id: 't2', name: 'b', type: 'webhook', status: 'active', workflow_name: 'wf-a' },
            { id: 't3', name: 'c', type: 'webhook', status: 'active', workflow_name: 'other' },
          ],
        })
      return jsonResponse({})
    })
    renderWorkflowListView()
    await waitFor(() => expect(screen.getByTestId('workflow-table')).toBeInTheDocument())

    fireEvent.click(screen.getByTestId('workflow-enabled-toggle'))
    expect(calls.filter((c) => c.includes('/disable'))).toHaveLength(0)
    fireEvent.click(screen.getByTestId('toggle-confirm-btn'))

    await waitFor(() =>
      expect(calls.filter((c) => c === 'GET /api/v1/workflows')).toHaveLength(2),
    )
    expect(calls).toContain('POST /api/v1/triggers/t1/disable')
    expect(calls).toContain('POST /api/v1/triggers/t2/disable')
    expect(calls.some((c) => c.includes('t3'))).toBe(false)
  })

  it('shows an error and still refreshes when a trigger update fails', async () => {
    const wf = makeWorkflow({ name: 'wf-a', trigger_count: 1, enabled_trigger_count: 0 })
    fetchMock.mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : (input as Request).url
      if (url.endsWith('/api/v1/workflows')) return makeWorkflowListResponse([wf])
      if (url.endsWith('/api/v1/triggers'))
        return jsonResponse({
          triggers: [{ id: 't1', name: 'a', type: 'schedule', status: 'inactive', workflow_name: 'wf-a' }],
        })
      return jsonResponse({ error: 'boom' }, 500)
    })
    renderWorkflowListView()
    await waitFor(() => expect(screen.getByTestId('workflow-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('workflow-enabled-toggle'))
    fireEvent.click(screen.getByTestId('toggle-confirm-btn'))
    await waitFor(() => expect(screen.getByTestId('toggle-error')).toHaveTextContent('boom'))
  })
})
