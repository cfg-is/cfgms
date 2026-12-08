// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * TriggerPanel test suite (Story #2731, Story #2986): trigger list rendering,
 * data states, create form, delete confirm dialog, schedule/webhook config
 * fields, edit form, and enable/disable toggle.
 */
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import TriggerPanel from './TriggerPanel.tsx'
import { triggerReasonSentence } from './useTriggers.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
})

function makeTriggersResponse(triggers: object[], status = 200) {
  return new Response(
    JSON.stringify({ triggers, count: triggers.length }),
    { status, headers: { 'Content-Type': 'application/json' } },
  )
}

function makeTrigger(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    id: 'trig-1',
    name: 'Daily sync',
    type: 'schedule',
    status: 'active',
    workflow_name: 'wf-1',
    ...overrides,
  }
}

function renderTriggerPanel() {
  const onClose = vi.fn()
  const result = render(
    <MemoryRouter>
      <AuthProvider>
        <TriggerPanel onClose={onClose} />
      </AuthProvider>
    </MemoryRouter>,
  )
  return { ...result, onClose }
}

describe('TriggerPanel — data states', () => {
  it('shows loading state while fetching triggers', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderTriggerPanel()
    expect(screen.getByTestId('trigger-loading')).toBeInTheDocument()
  })

  it('shows empty state when no triggers exist', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-empty')).toBeInTheDocument(),
    )
  })

  it('shows error notice when request fails', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([], 500))
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument())
    expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument()
  })

  it('renders a table with trigger rows', async () => {
    fetchMock.mockResolvedValue(
      makeTriggersResponse([makeTrigger(), makeTrigger({ id: 'trig-2', name: 'Weekly report' })]),
    )
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )
    expect(screen.getAllByTestId('trigger-row')).toHaveLength(2)
    expect(screen.getByText('Daily sync')).toBeInTheDocument()
    expect(screen.getByText('Weekly report')).toBeInTheDocument()
  })
})

describe('TriggerPanel — create form', () => {
  it('shows create form when New trigger is clicked', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-empty')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument()
    expect(screen.getByTestId('trigger-name-input')).toBeInTheDocument()
  })

  it('hides create form when toggled off', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-empty')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    expect(screen.queryByTestId('trigger-create-form')).toBeNull()
  })

  it('shows validation error when name is missing', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-empty')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    expect(screen.getByTestId('trigger-create-error')).toBeInTheDocument()
    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent(/name is required/i)
  })

  it('submits create form and refreshes list on success', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-empty')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))

    fireEvent.change(screen.getByTestId('trigger-name-input'), {
      target: { value: 'new-trigger' },
    })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), {
      target: { value: 'wf-1' },
    })
    fireEvent.change(screen.getByTestId('trigger-version-input'), {
      target: { value: '1.0.0' },
    })

    // Mock create response + list refresh
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(makeTrigger({ name: 'new-trigger' })), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    fetchMock.mockResolvedValueOnce(
      makeTriggersResponse([makeTrigger({ name: 'new-trigger' })]),
    )

    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))

    await waitFor(() =>
      expect(screen.queryByTestId('trigger-create-form')).toBeNull(),
    )
  })

  it('surfaces server error when create POST returns non-ok', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-empty')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))

    fireEvent.change(screen.getByTestId('trigger-name-input'), {
      target: { value: 'new-trigger' },
    })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), {
      target: { value: 'wf-1' },
    })
    fireEvent.change(screen.getByTestId('trigger-version-input'), {
      target: { value: '1.0.0' },
    })

    // Server rejects the create with a 409 and an error body.
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'trigger name already exists' }), {
        status: 409,
        headers: { 'Content-Type': 'application/json' },
      }),
    )

    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))

    await waitFor(() =>
      expect(screen.getByTestId('trigger-create-error')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent(
      /trigger name already exists/i,
    )
    // The form stays open so the user can correct and retry.
    expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument()
  })
})

describe('TriggerPanel — schedule/webhook fields', () => {
  it('reveals cron expression input when type is schedule', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-empty')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))

    // Default type is manual — no schedule input
    expect(screen.queryByTestId('trigger-schedule-expression-input')).toBeNull()

    // Switch to schedule type
    fireEvent.change(screen.getByTestId('trigger-type-select'), {
      target: { value: 'schedule' },
    })

    expect(screen.getByTestId('trigger-schedule-expression-input')).toBeInTheDocument()
  })

  it('reveals webhook path input when type is webhook', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-empty')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))

    expect(screen.queryByTestId('trigger-webhook-path-input')).toBeNull()

    fireEvent.change(screen.getByTestId('trigger-type-select'), {
      target: { value: 'webhook' },
    })

    expect(screen.getByTestId('trigger-webhook-path-input')).toBeInTheDocument()
  })

  it('includes schedule cron expression in create POST body', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-empty')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))

    fireEvent.change(screen.getByTestId('trigger-name-input'), {
      target: { value: 'my-schedule' },
    })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), {
      target: { value: 'wf-1' },
    })
    fireEvent.change(screen.getByTestId('trigger-version-input'), {
      target: { value: '1.0.0' },
    })
    fireEvent.change(screen.getByTestId('trigger-type-select'), {
      target: { value: 'schedule' },
    })
    fireEvent.change(screen.getByTestId('trigger-schedule-expression-input'), {
      target: { value: '0 * * * *' },
    })

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(makeTrigger({ type: 'schedule' })), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([]))

    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))

    await waitFor(() =>
      expect(screen.queryByTestId('trigger-create-form')).toBeNull(),
    )

    const postCall = fetchMock.mock.calls.find(
      ([url, opts]) =>
        typeof url === 'string' &&
        url === '/api/v1/triggers' &&
        (opts as RequestInit)?.method === 'POST',
    )
    expect(postCall).toBeDefined()
    const body = JSON.parse((postCall![1] as RequestInit).body as string) as Record<string, unknown>
    expect((body.schedule as Record<string, unknown>)?.cron_expression).toBe('0 * * * *')
  })

  it('includes webhook path in create POST body', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-empty')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))

    fireEvent.change(screen.getByTestId('trigger-name-input'), {
      target: { value: 'my-webhook' },
    })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), {
      target: { value: 'wf-1' },
    })
    fireEvent.change(screen.getByTestId('trigger-version-input'), {
      target: { value: '1.0.0' },
    })
    fireEvent.change(screen.getByTestId('trigger-type-select'), {
      target: { value: 'webhook' },
    })
    fireEvent.change(screen.getByTestId('trigger-webhook-path-input'), {
      target: { value: '/hooks/deploy' },
    })

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(makeTrigger({ type: 'webhook' })), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([]))

    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))

    await waitFor(() =>
      expect(screen.queryByTestId('trigger-create-form')).toBeNull(),
    )

    const postCall = fetchMock.mock.calls.find(
      ([url, opts]) =>
        typeof url === 'string' &&
        url === '/api/v1/triggers' &&
        (opts as RequestInit)?.method === 'POST',
    )
    expect(postCall).toBeDefined()
    const body = JSON.parse((postCall![1] as RequestInit).body as string) as Record<string, unknown>
    expect((body.webhook as Record<string, unknown>)?.path).toBe('/hooks/deploy')
  })
})

describe('TriggerPanel — edit', () => {
  it('shows edit form pre-filled when edit button is clicked', async () => {
    fetchMock.mockResolvedValueOnce(
      makeTriggersResponse([
        makeTrigger({ type: 'schedule', schedule: { cron_expression: '0 * * * *' } }),
      ]),
    )
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )

    // GET /triggers/trig-1 response (for edit pre-fill)
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify(
          makeTrigger({ type: 'schedule', schedule: { cron_expression: '0 * * * *' } }),
        ),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    )

    fireEvent.click(screen.getByTestId('trigger-edit-btn'))

    await waitFor(() =>
      expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument(),
    )

    expect((screen.getByTestId('trigger-name-input') as HTMLInputElement).value).toBe(
      'Daily sync',
    )
    expect(screen.getByTestId('trigger-schedule-expression-input')).toBeInTheDocument()
    expect(
      (screen.getByTestId('trigger-schedule-expression-input') as HTMLInputElement).value,
    ).toBe('0 * * * *')
  })

  it('submits PUT and refreshes list when edit form is saved', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([makeTrigger()]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )

    // GET for edit pre-fill
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(makeTrigger()), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )

    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    await waitFor(() =>
      expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument(),
    )

    // PUT response + list refresh
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(makeTrigger()), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([makeTrigger()]))

    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))

    await waitFor(() =>
      expect(screen.queryByTestId('trigger-create-form')).toBeNull(),
    )

    const putCall = fetchMock.mock.calls.find(
      ([url, opts]) =>
        typeof url === 'string' &&
        url.includes('/api/v1/triggers/') &&
        (opts as RequestInit)?.method === 'PUT',
    )
    expect(putCall).toBeDefined()
  })

  it('surfaces server error when edit PUT returns non-ok', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([makeTrigger()]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )

    // GET for edit pre-fill succeeds.
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(makeTrigger()), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )

    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    await waitFor(() =>
      expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument(),
    )

    // Server rejects the update with a 422 and an error body.
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'invalid schedule expression' }), {
        status: 422,
        headers: { 'Content-Type': 'application/json' },
      }),
    )

    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))

    await waitFor(() =>
      expect(screen.getByTestId('trigger-create-error')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent(
      /invalid schedule expression/i,
    )
    // The edit form stays open so the user can correct and retry.
    expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument()
  })

  it('surfaces error when single-trigger GET fails on edit open', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([makeTrigger()]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )

    // GET /triggers/trig-1 (for edit pre-fill) fails with a 404.
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'not found' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      }),
    )

    fireEvent.click(screen.getByTestId('trigger-edit-btn'))

    await waitFor(() =>
      expect(screen.getByTestId('trigger-create-error')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent(
      /failed to load trigger/i,
    )
  })
})

describe('TriggerPanel — enable/disable toggle', () => {
  it('calls /enable when trigger status is inactive', async () => {
    fetchMock.mockResolvedValueOnce(
      makeTriggersResponse([makeTrigger({ status: 'inactive' })]),
    )
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )

    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({ status: 'active', trigger_id: 'trig-1', message: 'Trigger enabled successfully' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    )
    fetchMock.mockResolvedValueOnce(
      makeTriggersResponse([makeTrigger({ status: 'active' })]),
    )

    fireEvent.click(screen.getByTestId('trigger-toggle-btn'))

    await waitFor(() => {
      const enableCall = fetchMock.mock.calls.find(
        ([url, opts]) =>
          typeof url === 'string' &&
          url.includes('/enable') &&
          (opts as RequestInit)?.method === 'POST',
      )
      expect(enableCall).toBeDefined()
    })
  })

  it('calls /disable when trigger status is active', async () => {
    fetchMock.mockResolvedValueOnce(
      makeTriggersResponse([makeTrigger({ status: 'active' })]),
    )
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )

    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({ status: 'inactive', trigger_id: 'trig-1', message: 'Trigger disabled successfully' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    )
    fetchMock.mockResolvedValueOnce(
      makeTriggersResponse([makeTrigger({ status: 'inactive' })]),
    )

    fireEvent.click(screen.getByTestId('trigger-toggle-btn'))

    await waitFor(() => {
      const disableCall = fetchMock.mock.calls.find(
        ([url, opts]) =>
          typeof url === 'string' &&
          url.includes('/disable') &&
          (opts as RequestInit)?.method === 'POST',
      )
      expect(disableCall).toBeDefined()
    })
  })

  it('toggle button is labelled Enable for inactive trigger', async () => {
    fetchMock.mockResolvedValueOnce(
      makeTriggersResponse([makeTrigger({ status: 'inactive' })]),
    )
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('trigger-toggle-btn')).toHaveTextContent(/enable/i)
  })

  it('toggle button is labelled Disable for active trigger', async () => {
    fetchMock.mockResolvedValueOnce(
      makeTriggersResponse([makeTrigger({ status: 'active' })]),
    )
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('trigger-toggle-btn')).toHaveTextContent(/disable/i)
  })

  it('surfaces toggle error when enable/disable POST returns non-ok', async () => {
    fetchMock.mockResolvedValueOnce(
      makeTriggersResponse([makeTrigger({ status: 'active' })]),
    )
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )

    // Server rejects the disable with a 500 and an error body.
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'trigger is busy converging' }), {
        status: 500,
        headers: { 'Content-Type': 'application/json' },
      }),
    )

    fireEvent.click(screen.getByTestId('trigger-toggle-btn'))

    await waitFor(() =>
      expect(screen.getByTestId('trigger-toggle-error')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('trigger-toggle-error')).toHaveTextContent(
      /trigger is busy converging/i,
    )
    // The trigger row remains since the toggle did not take effect.
    expect(screen.getByTestId('trigger-table')).toBeInTheDocument()
  })
})

describe('TriggerPanel — delete confirm', () => {
  it('shows delete confirm dialog when delete button is clicked', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([makeTrigger()]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('trigger-delete-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(screen.getByTestId('trigger-delete-confirm-btn')).toBeInTheDocument()
  })

  it('dismisses delete dialog when Cancel is clicked', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([makeTrigger()]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('trigger-delete-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /^cancel$/i }))
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('sends DELETE and refreshes list when confirmed', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([makeTrigger()]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('trigger-delete-btn'))

    // Queue DELETE + list-refresh responses before confirming (confirm fires fetch immediately)
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({ message: 'Trigger deleted successfully', trigger_id: 'trig-1' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    )
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([]))

    fireEvent.click(screen.getByTestId('trigger-delete-confirm-btn'))

    await waitFor(() =>
      expect(screen.queryByRole('dialog')).toBeNull(),
    )
  })

  it('shows delete error notice when DELETE fails', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([makeTrigger()]))
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId('trigger-delete-btn'))

    // Server rejects the delete with a 500 and an error body.
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'trigger is locked' }), {
        status: 500,
        headers: { 'Content-Type': 'application/json' },
      }),
    )

    fireEvent.click(screen.getByTestId('trigger-delete-confirm-btn'))

    // Dialog closes optimistically, then the error notice surfaces.
    await waitFor(() =>
      expect(screen.getByTestId('trigger-delete-error')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('trigger-delete-error')).toHaveTextContent(
      /trigger is locked/i,
    )
    // The trigger row remains since the delete did not take effect.
    expect(screen.getByTestId('trigger-table')).toBeInTheDocument()
  })
})

describe('TriggerPanel — close', () => {
  it('calls onClose when close button is clicked', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([]))
    const { onClose } = renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-empty')).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByRole('button', { name: /close triggers/i }))
    expect(onClose).toHaveBeenCalledOnce()
  })
})

describe('TriggerPanel — security (A9.1)', () => {
  it('renders trigger name and workflow as plain text, not HTML', async () => {
    const xss = '<img src=x onerror="window.__xssTrigger=1">'
    fetchMock.mockResolvedValue(
      makeTriggersResponse([makeTrigger({ name: xss, workflow_name: xss })]),
    )
    renderTriggerPanel()
    await waitFor(() =>
      expect(screen.getByTestId('trigger-table')).toBeInTheDocument(),
    )
    expect(screen.getAllByText(xss).length).toBeGreaterThan(0)
    expect(
      (window as unknown as Record<string, unknown>).__xssTrigger,
    ).toBeUndefined()
  })
})

describe('TriggerPanel — workflowName filter', () => {
  it('lists only the named workflow\'s triggers and defaults new triggers to it', async () => {
    fetchMock.mockResolvedValue(
      makeTriggersResponse([
        makeTrigger({ id: 'a', name: 'keep-me', workflow_name: 'wf-1' }),
        makeTrigger({ id: 'b', name: 'drop-me', workflow_name: 'wf-2' }),
      ]),
    )
    render(
      <MemoryRouter>
        <AuthProvider>
          <TriggerPanel onClose={vi.fn()} workflowName="wf-1" />
        </AuthProvider>
      </MemoryRouter>,
    )
    await waitFor(() => expect(screen.getAllByTestId('trigger-row')).toHaveLength(1))
    expect(screen.getByText('keep-me')).toBeInTheDocument()
    expect(screen.queryByText('drop-me')).toBeNull()
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    expect(screen.getByTestId('trigger-workflow-input')).toHaveValue('wf-1')
  })
})

// ── Presence tap (Issue #6488) ───────────────────────────────────────────────
// Creating, changing, enabling or manually running a trigger takes a presence tap
// for a human session; delete and disable do not. TriggerPanel reaches the API only
// through apiFetch, whose CFGMS-StepUp path raises the shared StepUpModal and retries
// with X-Presence-Token — the same path WorkflowApprovalPanel relies on.

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  })
const envelope = (data: unknown) => ({ data, timestamp: new Date().toISOString() })

const tapCredential = {
  id: 'cred-id',
  type: 'public-key',
  rawId: new TextEncoder().encode('cred-id').buffer,
  response: {
    clientDataJSON: new TextEncoder().encode('{"type":"webauthn.get"}').buffer,
    authenticatorData: new TextEncoder().encode('authenticator-data').buffer,
    signature: new TextEncoder().encode('signature').buffer,
    userHandle: null,
  },
  getClientExtensionResults: () => ({}),
  authenticatorAttachment: null,
  toJSON: () => ({}),
}

function presenceRoutes(url: string): Response | undefined {
  if (url.includes('presence/begin')) {
    return json(
      200,
      envelope({
        publicKey: {
          challenge: 'Y2hhbGxlbmdl',
          timeout: 60000,
          rpId: 'localhost',
          allowCredentials: [{ type: 'public-key', id: 'Y3JlZA', transports: ['internal'] }],
          userVerification: 'required',
        },
      }),
    )
  }
  if (url.includes('presence/finish')) {
    return json(200, envelope({ presence_token: 'tap-token-1', expires_in: 30 }))
  }
  return undefined
}

function triggerStepUpRequired(): Response {
  return json(
    401,
    { error: 'step_up_required', required_assurance: 'strong', presence_required: true },
    {
      'WWW-Authenticate':
        'CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="trigger:manage"',
    },
  )
}

describe('TriggerPanel — presence tap', () => {
  it('completes a create through the step-up path: 401 challenge, tap, retry with X-Presence-Token', async () => {
    vi.stubGlobal('navigator', { credentials: { get: vi.fn().mockResolvedValue(tapCredential) } })
    const posts: { token: string | null; body: unknown }[] = []
    let created = false
    fetchMock.mockImplementation((input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      const presence = presenceRoutes(url)
      if (presence) return Promise.resolve(presence)
      if (method === 'POST' && url === '/api/v1/triggers') {
        const token = new Headers(init?.headers).get('X-Presence-Token')
        posts.push({ token, body: JSON.parse(String(init?.body)) })
        if (['tap-token-1'].includes(token ?? '')) {
          created = true
          return Promise.resolve(json(201, makeTrigger({ name: 'new-trigger' })))
        }
        return Promise.resolve(triggerStepUpRequired())
      }
      if (method === 'GET' && url.startsWith('/api/v1/triggers')) {
        return Promise.resolve(makeTriggersResponse(created ? [makeTrigger({ name: 'new-trigger' })] : []))
      }
      return Promise.resolve(json(404, { error: 'unexpected request ' + method + ' ' + url }))
    })

    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())

    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    fireEvent.change(screen.getByTestId('trigger-name-input'), { target: { value: 'new-trigger' } })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-1' } })
    fireEvent.change(screen.getByTestId('trigger-version-input'), { target: { value: '1.0.0' } })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))

    await waitFor(() => expect(screen.getByTestId('step-up-overlay')).toBeInTheDocument())
    expect(posts).toHaveLength(1)
    expect(posts[0]!.token).toBeNull()

    fireEvent.click(await screen.findByTestId('step-up-verify-btn'))

    await waitFor(() => expect(posts).toHaveLength(2))
    expect(posts[1]!.token).toBe('tap-token-1')
    expect(posts[1]!.body).toEqual(posts[0]!.body)
    await waitFor(() => expect(screen.queryByTestId('trigger-create-form')).toBeNull())
    await waitFor(() => expect(screen.getByTestId('trigger-table')).toBeInTheDocument())
  })

  it('creates nothing and sends no retry when the tap is cancelled', async () => {
    const posts: (string | null)[] = []
    fetchMock.mockImplementation((input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (method === 'POST' && url === '/api/v1/triggers') {
        posts.push(new Headers(init?.headers).get('X-Presence-Token'))
        return Promise.resolve(triggerStepUpRequired())
      }
      if (method === 'GET' && url.startsWith('/api/v1/triggers')) {
        return Promise.resolve(makeTriggersResponse([]))
      }
      return Promise.resolve(json(404, { error: 'unexpected request ' + method + ' ' + url }))
    })

    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    fireEvent.change(screen.getByTestId('trigger-name-input'), { target: { value: 'new-trigger' } })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-1' } })
    fireEvent.change(screen.getByTestId('trigger-version-input'), { target: { value: '1.0.0' } })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))

    await waitFor(() => expect(screen.getByTestId('step-up-overlay')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('step-up-cancel-btn'))

    await waitFor(() => expect(screen.queryByTestId('step-up-overlay')).toBeNull())
    expect(posts).toEqual([null])
  })

  it('deletes a trigger with no step-up and no presence token', async () => {
    fetchMock.mockImplementation((input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (method === 'DELETE' && url === '/api/v1/triggers/trig-1') {
        return Promise.resolve(json(200, { message: 'Trigger deleted successfully', trigger_id: 'trig-1' }))
      }
      if (method === 'GET' && url.startsWith('/api/v1/triggers')) {
        return Promise.resolve(makeTriggersResponse([makeTrigger()]))
      }
      return Promise.resolve(json(404, { error: 'unexpected request ' + method + ' ' + url }))
    })

    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('trigger-delete-btn'))
    fireEvent.click(screen.getByTestId('trigger-delete-confirm-btn'))

    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(screen.queryByTestId('step-up-overlay')).toBeNull()
    const deletes = fetchMock.mock.calls.filter(([, i]) => i?.method === 'DELETE')
    expect(deletes).toHaveLength(1)
    expect(new Headers(deletes[0]![1]!.headers).get('X-Presence-Token')).toBeNull()
    expect(fetchMock.mock.calls.some(([u]) => String(u).includes('presence'))).toBe(false)
  })

  it('disables a trigger with no step-up and no presence token', async () => {
    fetchMock.mockImplementation((input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (method === 'POST' && url === '/api/v1/triggers/trig-1/disable') {
        return Promise.resolve(json(200, { status: 'inactive', trigger_id: 'trig-1', message: 'Trigger disabled successfully' }))
      }
      if (method === 'GET' && url.startsWith('/api/v1/triggers')) {
        return Promise.resolve(makeTriggersResponse([makeTrigger({ status: 'active' })]))
      }
      return Promise.resolve(json(404, { error: 'unexpected request ' + method + ' ' + url }))
    })

    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('trigger-toggle-btn'))

    await waitFor(() => {
      const disables = fetchMock.mock.calls.filter(([u]) => String(u).endsWith('/disable'))
      expect(disables).toHaveLength(1)
      expect(new Headers(disables[0]![1]!.headers).get('X-Presence-Token')).toBeNull()
    })
    expect(screen.queryByTestId('step-up-overlay')).toBeNull()
    expect(fetchMock.mock.calls.some(([u]) => String(u).includes('presence'))).toBe(false)
  })
})

// ── Owner and pinned version (Issue #6490) ───────────────────────────────────
// Every trigger has an owner and a pinned published workflow version. A trigger
// without them does not fire until a person claims it; the controller stops a
// trigger whose owner was disabled or deleted.

interface Sent {
  method: string
  url: string
  body: unknown
  token: string | null
}

/*
 * A routed fetch: GET /api/v1/triggers answers `list()` (any query), presence routes
 * answer the shared passkey step, and `extra` answers anything else first.
 */
function routeFetch(
  list: () => object[],
  extra: (method: string, url: string, init?: RequestInit) => Response | Promise<Response> | undefined = () => undefined,
): Sent[] {
  const sent: Sent[] = []
  fetchMock.mockImplementation((input, init) => {
    const url = String(input)
    const method = init?.method ?? 'GET'
    const presence = presenceRoutes(url)
    if (presence) return Promise.resolve(presence)
    sent.push({
      method,
      url,
      body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined,
      token: new Headers(init?.headers).get('X-Presence-Token'),
    })
    const answer = extra(method, url, init)
    if (answer !== undefined) return Promise.resolve(answer)
    if (method === 'GET' && url.startsWith('/api/v1/triggers')) {
      return Promise.resolve(makeTriggersResponse(list()))
    }
    return Promise.resolve(json(404, { error: 'unexpected request ' + method + ' ' + url }))
  })
  return sent
}

function renderWithWorkflow(workflowName: string) {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <TriggerPanel onClose={vi.fn()} workflowName={workflowName} />
      </AuthProvider>
    </MemoryRouter>,
  )
}

const posts = (sent: Sent[], url: string) => sent.filter((s) => s.method === 'POST' && s.url === url)

describe('TriggerPanel — workflow version on create', () => {
  it('sends workflow_version on create, and says a trigger keeps its version', async () => {
    const sent = routeFetch(() => [], (method, url) =>
      method === 'POST' && url === '/api/v1/triggers' ? json(201, makeTrigger()) : undefined,
    )
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    expect(screen.getByTestId('trigger-version-help')).toHaveTextContent(
      'A trigger always runs this published version. Publishing a newer version does not change it.',
    )
    fireEvent.change(screen.getByTestId('trigger-name-input'), { target: { value: 'nightly' } })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-1' } })
    fireEvent.change(screen.getByTestId('trigger-version-input'), { target: { value: '1.2.0' } })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))

    await waitFor(() => expect(screen.queryByTestId('trigger-create-form')).toBeNull())
    const creates = posts(sent, '/api/v1/triggers')
    expect(creates).toHaveLength(1)
    expect(creates[0]!.body).toMatchObject({ name: 'nightly', workflow_name: 'wf-1', workflow_version: '1.2.0' })
  })

  it('blocks a create without a version and sends nothing', async () => {
    const sent = routeFetch(() => [])
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    fireEvent.change(screen.getByTestId('trigger-name-input'), { target: { value: 'nightly' } })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-1' } })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))

    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent(/workflow version is required/i)
    expect(sent.filter((s) => s.method !== 'GET')).toHaveLength(0)
  })

  it('blocks a version that is not MAJOR.MINOR.PATCH and sends nothing', async () => {
    const sent = routeFetch(() => [])
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    fireEvent.change(screen.getByTestId('trigger-name-input'), { target: { value: 'nightly' } })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-1' } })
    fireEvent.change(screen.getByTestId('trigger-version-input'), { target: { value: 'latest' } })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))

    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent(/MAJOR\.MINOR\.PATCH/)
    expect(sent.filter((s) => s.method !== 'GET')).toHaveLength(0)
  })

  it('prefills the latest stored version when it is published', async () => {
    routeFetch(() => [], (method, url) =>
      method === 'GET' && url === '/api/v1/workflows/wf-1'
        ? json(200, { name: 'wf-1', version: '1.3.0', publication: { signer_account_id: 'a', signed_at: '2026-01-01T00:00:00Z' } })
        : undefined,
    )
    renderWithWorkflow('wf-1')
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    await waitFor(() => expect(screen.getByTestId('trigger-version-input')).toHaveValue('1.3.0'))
  })

  it('leaves the field empty when the latest stored version is not published', async () => {
    const sent = routeFetch(() => [], (method, url) =>
      method === 'GET' && url === '/api/v1/workflows/wf-1' ? json(200, { name: 'wf-1', version: '1.4.0' }) : undefined,
    )
    renderWithWorkflow('wf-1')
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    await waitFor(() => expect(sent.some((s) => s.url === '/api/v1/workflows/wf-1')).toBe(true))
    expect(screen.getByTestId('trigger-version-input')).toHaveValue('')
  })

  it('prefills when a typed workflow name is left, without replacing a typed version', async () => {
    routeFetch(() => [], (method, url) =>
      method === 'GET' && url.startsWith('/api/v1/workflows/')
        ? json(200, { name: 'x', version: '2.0.0', publication: { signer_account_id: 'a', signed_at: '2026-01-01T00:00:00Z' } })
        : undefined,
    )
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-2' } })
    fireEvent.blur(screen.getByTestId('trigger-workflow-input'))
    await waitFor(() => expect(screen.getByTestId('trigger-version-input')).toHaveValue('2.0.0'))

    fireEvent.change(screen.getByTestId('trigger-version-input'), { target: { value: '1.9.0' } })
    fireEvent.blur(screen.getByTestId('trigger-workflow-input'))
    await new Promise((r) => setTimeout(r, 20))
    expect(screen.getByTestId('trigger-version-input')).toHaveValue('1.9.0')
  })
})

describe('TriggerPanel — owner, version, attention and last fire in the list', () => {
  it('shows owner, pinned version, every attention marker, the stopped reason and last fires', async () => {
    routeFetch(() => [
      makeTrigger({
        id: 'a',
        name: 'owned',
        owner: 'acct-7',
        workflow_version: '1.2.0',
        attention: [],
        last_fire: { at: '2026-12-02T09:00:00Z', outcome: 'started', targets: ['t1'], execution_ids: ['e1'] },
      }),
      makeTrigger({ id: 'b', name: 'legacy', owner: '', attention: ['owner_unknown', 'not_pinned'] }),
      makeTrigger({
        id: 'c',
        name: 'stopped-one',
        owner: 'acct-9',
        workflow_version: '1.0.0',
        attention: ['stopped'],
        stopped: { reason: 'owner_disabled', at: '2026-12-02T10:00:00Z' },
        last_fire: {
          at: '2026-12-02T10:00:00Z',
          outcome: 'refused',
          reason: 'owner_disabled',
        },
      }),
      makeTrigger({
        id: 'd',
        name: 'partial',
        owner: 'acct-7',
        workflow_version: '1.2.0',
        last_fire: {
          at: '2026-12-03T09:00:00Z',
          outcome: 'started',
          dropped: [{ tenant: 'client-b', reason: 'owner_lost_access' }],
        },
      }),
    ])
    renderTriggerPanel()
    const rows = await screen.findAllByTestId('trigger-row')
    expect(rows).toHaveLength(4)
    const [owned, legacy, stopped, partial] = rows as [HTMLElement, HTMLElement, HTMLElement, HTMLElement]

    expect(within(owned).getByTestId('trigger-owner')).toHaveTextContent('acct-7')
    expect(within(owned).getByTestId('trigger-version')).toHaveTextContent('1.2.0')
    expect(within(owned).queryAllByTestId('trigger-attention')).toHaveLength(0)
    expect(within(owned).getByTestId('trigger-last-fire')).toHaveTextContent(/started/)
    expect(within(owned).getByTestId('trigger-last-fire')).not.toHaveTextContent(/refused/)

    const legacyMarkers = within(legacy).getAllByTestId('trigger-attention').map((m) => m.textContent)
    expect(legacyMarkers).toEqual(['No owner: does not run until claimed', 'No pinned version: does not run'])
    expect(within(legacy).getByTestId('trigger-owner')).toHaveTextContent('—')
    expect(within(legacy).getByTestId('trigger-version')).toHaveTextContent('—')

    expect(within(stopped).getByTestId('trigger-attention')).toHaveTextContent(
      `Stopped: ${triggerReasonSentence('owner_disabled')}`,
    )
    expect(within(stopped).getByTestId('trigger-last-fire')).toHaveTextContent(
      `refused: ${triggerReasonSentence('owner_disabled')}`,
    )

    const dropped = within(partial).getByTestId('trigger-last-fire-dropped')
    expect(dropped).toHaveTextContent('client-b')
    expect(dropped).toHaveTextContent(triggerReasonSentence('owner_lost_access'))
  })

  it('shows a failed fire and an unknown outcome as the word followed by the reason sentence', async () => {
    routeFetch(() => [
      makeTrigger({
        id: 'f',
        name: 'failed-one',
        owner: 'acct-7',
        workflow_version: '1.2.0',
        last_fire: { at: '2026-12-04T09:00:00Z', outcome: 'failed', reason: 'start_failed' },
      }),
      makeTrigger({
        id: 'u',
        name: 'future-one',
        owner: 'acct-7',
        workflow_version: '1.2.0',
        last_fire: { at: '2026-12-04T09:00:00Z', outcome: 'deferred', reason: 'version_not_verified' },
      }),
    ])
    renderTriggerPanel()
    const [failed, future] = (await screen.findAllByTestId('trigger-row')) as [HTMLElement, HTMLElement]
    expect(within(failed).getByTestId('trigger-last-fire')).toHaveTextContent('failed: The run could not be started.')
    expect(within(future).getByTestId('trigger-last-fire')).toHaveTextContent(
      `deferred: ${triggerReasonSentence('version_not_verified')}`,
    )
  })

  it('renders an old controller\'s triggers as before: no marker, no owner, no version, no crash', async () => {
    routeFetch(() => [makeTrigger(), makeTrigger({ id: 'trig-2', name: 'Weekly report', type: 'manual' })])
    renderTriggerPanel()
    const rows = await screen.findAllByTestId('trigger-row')
    expect(rows).toHaveLength(2)
    expect(screen.queryAllByTestId('trigger-attention')).toHaveLength(0)
    expect(screen.queryAllByTestId('trigger-last-fire')).toHaveLength(0)
    for (const r of rows) {
      expect(within(r).getByTestId('trigger-owner')).toHaveTextContent('—')
      expect(within(r).getByTestId('trigger-version')).toHaveTextContent('—')
    }
    expect(screen.getByText('Daily sync')).toBeInTheDocument()
  })

  it('renders reason codes and owner IDs as plain text', async () => {
    const xss = '<img src=x onerror="window.__xssOwner=1">'
    routeFetch(() => [
      makeTrigger({ owner: xss, attention: ['stopped'], stopped: { reason: xss, at: 't' } }),
    ])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    expect(screen.getByTestId('trigger-owner')).toHaveTextContent(xss)
    expect(screen.getByTestId('trigger-attention')).toHaveTextContent(`Stopped: ${xss}`)
    expect((window as unknown as Record<string, unknown>).__xssOwner).toBeUndefined()
  })
})

describe('TriggerPanel — Needs attention filter', () => {
  it('sends ?attention=any for Needs attention and none for All', async () => {
    const sent = routeFetch(() => [makeTrigger()])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    expect(screen.getByTestId('trigger-filter-all')).toHaveAttribute('aria-pressed', 'true')
    fireEvent.click(screen.getByTestId('trigger-filter-attention'))
    await waitFor(() => expect(sent.some((s) => s.url === '/api/v1/triggers?attention=any')).toBe(true))
    expect(screen.getByTestId('trigger-filter-attention')).toHaveAttribute('aria-pressed', 'true')
    const before = sent.filter((s) => s.url === '/api/v1/triggers').length
    fireEvent.click(screen.getByTestId('trigger-filter-all'))
    await waitFor(() => expect(sent.filter((s) => s.url === '/api/v1/triggers').length).toBe(before + 1))
  })
})

describe('TriggerPanel — claim', () => {
  const legacy = () => makeTrigger({ owner: '', attention: ['owner_unknown', 'not_pinned'] })
  const claimed = () => makeTrigger({ owner: 'acct-me', workflow_version: '1.2.0', attention: [] })

  it('offers Claim / take over on every row', async () => {
    routeFetch(() => [legacy(), makeTrigger({ id: 'trig-2', owner: 'acct-x', workflow_version: '1.0.0' })])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    const btns = screen.getAllByTestId('trigger-claim-btn')
    expect(btns).toHaveLength(2)
    for (const b of btns) expect(b).toHaveTextContent('Claim / take over')
  })

  it('sends one claim with the version on a double click and updates the row from the answer', async () => {
    let release: (r: Response) => void = () => {}
    const sent = routeFetch(() => [legacy()], (method, url) => {
      if (method === 'GET' && url === '/api/v1/workflows/wf-1') {
        return json(200, { name: 'wf-1', version: '1.2.0', publication: { signer_account_id: 'a', signed_at: '2026-01-01T00:00:00Z' } })
      }
      if (method === 'POST' && url === '/api/v1/triggers/trig-1/claim') {
        return new Promise<Response>((resolve) => {
          release = resolve
        })
      }
      return undefined
    })
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))

    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent(
      'You become the owner. The trigger runs on your authority and stops if your account is disabled.',
    )
    expect(within(dialog).getByTestId('claim-reactivates')).toHaveTextContent(
      'A trigger the controller had stopped becomes active again.',
    )
    expect(within(dialog).getByTestId('trigger-version-help')).toBeInTheDocument()
    await waitFor(() => expect(within(dialog).getByTestId('claim-version-input')).toHaveValue('1.2.0'))

    const confirm = within(dialog).getByTestId('claim-confirm-btn')
    fireEvent.click(confirm)
    fireEvent.click(confirm)
    await waitFor(() => expect(confirm).toBeDisabled())
    expect(posts(sent, '/api/v1/triggers/trig-1/claim')).toHaveLength(1)
    expect(posts(sent, '/api/v1/triggers/trig-1/claim')[0]!.body).toEqual({ workflow_version: '1.2.0' })

    release(json(200, claimed()))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(screen.getByTestId('trigger-owner')).toHaveTextContent('acct-me')
    expect(screen.getByTestId('trigger-version')).toHaveTextContent('1.2.0')
    expect(screen.queryAllByTestId('trigger-attention')).toHaveLength(0)
    expect(posts(sent, '/api/v1/triggers/trig-1/claim')).toHaveLength(1)
  })

  it('goes through the shared passkey step on a step-up 401 and replays the same body', async () => {
    vi.stubGlobal('navigator', { credentials: { get: vi.fn().mockResolvedValue(tapCredential) } })
    const sent = routeFetch(() => [legacy()], (method, url, init) => {
      if (method === 'GET' && url.startsWith('/api/v1/workflows/')) return json(404, { error: 'no' })
      if (method === 'POST' && url === '/api/v1/triggers/trig-1/claim') {
        const token = new Headers(init?.headers).get('X-Presence-Token')
        return token === 'tap-token-1' ? json(200, claimed()) : triggerStepUpRequired()
      }
      return undefined
    })
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    fireEvent.change(screen.getByTestId('claim-version-input'), { target: { value: '1.2.0' } })
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))

    await waitFor(() => expect(screen.getByTestId('step-up-overlay')).toBeInTheDocument())
    fireEvent.click(await screen.findByTestId('step-up-verify-btn'))

    await waitFor(() => expect(posts(sent, '/api/v1/triggers/trig-1/claim')).toHaveLength(2))
    const [first, retry] = posts(sent, '/api/v1/triggers/trig-1/claim') as [Sent, Sent]
    expect(first.token).toBeNull()
    expect(retry.token).toBe('tap-token-1')
    expect(retry.body).toEqual(first.body)
    await waitFor(() => expect(screen.getByTestId('trigger-owner')).toHaveTextContent('acct-me'))
  })

  it('blocks a claim without a version and sends nothing', async () => {
    const sent = routeFetch(() => [legacy()], (method, url) =>
      method === 'GET' && url.startsWith('/api/v1/workflows/') ? json(404, { error: 'no' }) : undefined,
    )
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))
    expect(within(screen.getByRole('dialog')).getByRole('alert')).toHaveTextContent(/workflow version is required/i)
    expect(posts(sent, '/api/v1/triggers/trig-1/claim')).toHaveLength(0)
  })

  const claimCodes: [number, string][] = [
    [400, 'not_pinned'],
    [400, 'not_a_person'],
    [403, 'permission_missing'],
    [404, 'version_not_found'],
    [409, 'version_not_published'],
    [400, 'scope_unsupported'],
    [400, 'authority_unsupported'],
    [503, 'audit_failed'],
  ]

  it.each(claimCodes)('shows the sentence of a %i %s in an alert', async (status, code) => {
    routeFetch(() => [legacy()], (method, url) => {
      if (method === 'GET' && url.startsWith('/api/v1/workflows/')) return json(404, { error: 'no' })
      if (method === 'POST' && url.endsWith('/claim')) return json(status, { error: 'server words', code })
      return undefined
    })
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    fireEvent.change(screen.getByTestId('claim-version-input'), { target: { value: '1.2.0' } })
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))
    const alert = await within(screen.getByRole('dialog')).findByRole('alert')
    expect(alert).toHaveTextContent(triggerReasonSentence(code))
    expect(screen.getByTestId('claim-confirm-btn')).not.toBeDisabled()
  })

  it('shows the controller text as plain text for an unknown code', async () => {
    const text = '<b onclick="x()">Something new went wrong.</b>'
    routeFetch(() => [legacy()], (method, url) => {
      if (method === 'GET' && url.startsWith('/api/v1/workflows/')) return json(404, { error: 'no' })
      if (method === 'POST' && url.endsWith('/claim')) return json(409, { error: text, code: 'brand_new' })
      return undefined
    })
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    fireEvent.change(screen.getByTestId('claim-version-input'), { target: { value: '1.2.0' } })
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))
    const alert = await within(screen.getByRole('dialog')).findByRole('alert')
    expect(alert.textContent).toBe(text)
    expect(alert.querySelector('b')).toBeNull()
  })
})

describe('TriggerPanel — edit by someone who is not the owner', () => {
  it('shows the not_owner sentence with the Claim action next to it', async () => {
    const owned = makeTrigger({ owner: 'acct-other', workflow_version: '1.0.0' })
    const sent = routeFetch(() => [owned], (method, url) => {
      if (method === 'GET' && url === '/api/v1/triggers/trig-1') return json(200, owned)
      if (method === 'PUT' && url === '/api/v1/triggers/trig-1') {
        return json(409, { error: 'caller is not the owner', code: 'not_owner' })
      }
      return undefined
    })
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    await waitFor(() => expect(screen.getByTestId('trigger-version-input')).toHaveValue('1.0.0'))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))

    await waitFor(() =>
      expect(screen.getByTestId('trigger-create-error')).toHaveTextContent(
        'Only the owner can change this trigger. Claim it to take it over.',
      ),
    )
    const put = sent.find((s) => s.method === 'PUT')
    expect(put?.body).toMatchObject({ workflow_version: '1.0.0' })

    fireEvent.click(screen.getByTestId('trigger-form-claim-btn'))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByTestId('claim-version-input')).toHaveValue('1.0.0')
  })
})

describe('TriggerPanel — run now', () => {
  it('shows the reason sentence when the fire-time check refuses with 409', async () => {
    const sent = routeFetch(() => [makeTrigger({ owner: '', attention: ['owner_unknown'] })], (method, url) =>
      method === 'POST' && url === '/api/v1/triggers/trig-1/execute'
        ? json(409, { error: 'refused', code: 'owner_unknown' })
        : undefined,
    )
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-run-btn'))
    fireEvent.click(screen.getByTestId('trigger-run-confirm-btn'))
    expect(await screen.findByTestId('trigger-run-error')).toHaveTextContent(triggerReasonSentence('owner_unknown'))
    expect(screen.getByTestId('trigger-run-error')).toHaveAttribute('role', 'alert')
    expect(posts(sent, '/api/v1/triggers/trig-1/execute')).toHaveLength(1)
  })

  it('says the run started when the controller accepts it', async () => {
    routeFetch(() => [makeTrigger({ owner: 'a', workflow_version: '1.0.0' })], (method, url) =>
      method === 'POST' && url === '/api/v1/triggers/trig-1/execute' ? json(200, { id: 'x' }) : undefined,
    )
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-run-btn'))
    fireEvent.click(screen.getByTestId('trigger-run-confirm-btn'))
    expect(await screen.findByTestId('trigger-run-ok')).toHaveTextContent(/started/i)
  })
})

// ── Review fixes (Issue #6490) ────────────────────────────────────────────────

const published = (version: string) =>
  json(200, { name: 'wf', version, publication: { signer_account_id: 'a', signed_at: '2026-01-01T00:00:00Z' } })

/* Two native clicks with no re-render in between: only a ref guard stops the second. */
function doubleClickNoRender(el: HTMLElement) {
  act(() => {
    el.click()
    el.click()
  })
}

describe('TriggerPanel — markers from the data', () => {
  it('marks a trigger stopped from its stopped record even without attention', async () => {
    routeFetch(() => [makeTrigger({ owner: 'a', workflow_version: '1.0.0', stopped: { reason: 'owner_deleted', at: 't' } })])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    expect(screen.getAllByTestId('trigger-attention').map((m) => m.textContent)).toEqual([
      `Stopped: ${triggerReasonSentence('owner_deleted')}`,
    ])
  })

  it('shows two markers at once, each once', async () => {
    routeFetch(() => [
      makeTrigger({
        owner: '',
        attention: ['owner_unknown', 'stopped', 'owner_unknown'],
        stopped: { reason: 'owner_disabled', at: 't' },
      }),
    ])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    expect(screen.getAllByTestId('trigger-attention').map((m) => m.textContent)).toEqual([
      `Stopped: ${triggerReasonSentence('owner_disabled')}`,
      'No owner: does not run until claimed',
    ])
  })

  it('derives no marker from a missing owner or version alone', async () => {
    routeFetch(() => [makeTrigger({ owner: '' })])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    expect(screen.queryAllByTestId('trigger-attention')).toHaveLength(0)
  })
})

describe('TriggerPanel — prefill follows the newest lookup', () => {
  it('clears a prefilled version when the next workflow has none to offer', async () => {
    routeFetch(() => [], (method, url) => {
      if (method === 'GET' && url === '/api/v1/workflows/wf-a') return published('1.3.0')
      if (method === 'GET' && url === '/api/v1/workflows/wf-b') return json(404, { error: 'no' })
      return undefined
    })
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    const wf = screen.getByTestId('trigger-workflow-input')
    fireEvent.change(wf, { target: { value: 'wf-a' } })
    fireEvent.blur(wf)
    await waitFor(() => expect(screen.getByTestId('trigger-version-input')).toHaveValue('1.3.0'))
    fireEvent.change(wf, { target: { value: 'wf-b' } })
    fireEvent.blur(wf)
    await waitFor(() => expect(screen.getByTestId('trigger-version-input')).toHaveValue(''))
  })

  it('lets a late answer after Cancel change nothing', async () => {
    let release: (r: Response) => void = () => {}
    routeFetch(() => [], (method, url) =>
      method === 'GET' && url === '/api/v1/workflows/wf-a'
        ? new Promise<Response>((resolve) => {
            release = resolve
          })
        : undefined,
    )
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-a' } })
    fireEvent.blur(screen.getByTestId('trigger-workflow-input'))
    fireEvent.click(screen.getByRole('button', { name: /^cancel$/i }))
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    await act(async () => {
      release(published('9.9.9'))
      await new Promise((r) => setTimeout(r, 10))
    })
    expect(screen.getByTestId('trigger-version-input')).toHaveValue('')
  })
})

describe('TriggerPanel — one request per guarded action', () => {
  it('sends one create on two clicks with no re-render between them', async () => {
    const sent = routeFetch(() => [], (method, url) =>
      method === 'POST' && url === '/api/v1/triggers' ? new Promise<Response>(() => {}) : undefined,
    )
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    fireEvent.change(screen.getByTestId('trigger-name-input'), { target: { value: 'n' } })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-1' } })
    fireEvent.change(screen.getByTestId('trigger-version-input'), { target: { value: '1.0.0' } })
    doubleClickNoRender(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(posts(sent, '/api/v1/triggers')).toHaveLength(1))
    await new Promise((r) => setTimeout(r, 10))
    expect(posts(sent, '/api/v1/triggers')).toHaveLength(1)
  })

  it('sends one claim on two clicks with no re-render between them', async () => {
    const sent = routeFetch(() => [makeTrigger({ workflow_version: '1.0.0', owner: 'x' })], (method, url) =>
      method === 'POST' && url.endsWith('/claim') ? new Promise<Response>(() => {}) : undefined,
    )
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    doubleClickNoRender(screen.getByTestId('claim-confirm-btn'))
    await waitFor(() => expect(posts(sent, '/api/v1/triggers/trig-1/claim')).toHaveLength(1))
    await new Promise((r) => setTimeout(r, 10))
    expect(posts(sent, '/api/v1/triggers/trig-1/claim')).toHaveLength(1)
  })

  it('sends one run on two confirm clicks with no re-render between them', async () => {
    const sent = routeFetch(() => [makeTrigger({ owner: 'x', workflow_version: '1.0.0' })], (method, url) =>
      method === 'POST' && url.endsWith('/execute') ? new Promise<Response>(() => {}) : undefined,
    )
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-run-btn'))
    doubleClickNoRender(screen.getByTestId('trigger-run-confirm-btn'))
    await waitFor(() => expect(posts(sent, '/api/v1/triggers/trig-1/execute')).toHaveLength(1))
    await new Promise((r) => setTimeout(r, 10))
    expect(posts(sent, '/api/v1/triggers/trig-1/execute')).toHaveLength(1)
  })
})

describe('TriggerPanel — run now confirm', () => {
  it('names the owner whose authority the run uses, and sends nothing until confirmed', async () => {
    const sent = routeFetch(() => [makeTrigger({ name: 'Daily sync', owner: 'acct-7', workflow_version: '1.0.0' })])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-run-btn'))
    expect(screen.getByTestId('trigger-run-confirm-text')).toHaveTextContent(
      "Run Daily sync now? The run uses the authority of the trigger's owner (acct-7), not yours.",
    )
    fireEvent.click(screen.getByRole('button', { name: /^cancel$/i }))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(posts(sent, '/api/v1/triggers/trig-1/execute')).toHaveLength(0)
  })

  it('reloads the list after a started run, and clears the result when another action starts', async () => {
    let fired = false
    const sent = routeFetch(
      () => [
        makeTrigger({
          owner: 'acct-7',
          workflow_version: '1.0.0',
          ...(fired ? { last_fire: { at: '2026-12-05T09:00:00Z', outcome: 'started' } } : {}),
        }),
      ],
      (method, url) => {
        if (method === 'POST' && url.endsWith('/execute')) {
          fired = true
          return json(200, { id: 'x' })
        }
        if (method === 'POST' && url.endsWith('/disable')) return json(200, {})
        return undefined
      },
    )
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    const listReads = () => sent.filter((s) => s.method === 'GET' && s.url === '/api/v1/triggers').length
    const before = listReads()
    fireEvent.click(screen.getByTestId('trigger-run-btn'))
    fireEvent.click(screen.getByTestId('trigger-run-confirm-btn'))
    expect(await screen.findByTestId('trigger-run-ok')).toBeInTheDocument()
    await waitFor(() => expect(listReads()).toBe(before + 1))
    await waitFor(() => expect(screen.getByTestId('trigger-last-fire')).toHaveTextContent('started'))

    fireEvent.click(screen.getByTestId('trigger-toggle-btn'))
    expect(screen.queryByTestId('trigger-run-ok')).toBeNull()
  })
})

describe('TriggerPanel — claim in the Needs attention view', () => {
  it('reloads the filtered list so the claimed row leaves it', async () => {
    let claimed = false
    const sent = routeFetch(
      () => (claimed ? [] : [makeTrigger({ owner: '', attention: ['owner_unknown'] })]),
      (method, url) => {
        if (method === 'GET' && url.startsWith('/api/v1/workflows/')) return json(404, { error: 'no' })
        if (method === 'POST' && url.endsWith('/claim')) {
          claimed = true
          return json(200, makeTrigger({ owner: 'me', workflow_version: '1.0.0', attention: [] }))
        }
        return undefined
      },
    )
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-filter-attention'))
    await waitFor(() => expect(sent.some((s) => s.url === '/api/v1/triggers?attention=any')).toBe(true))
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    fireEvent.change(screen.getByTestId('claim-version-input'), { target: { value: '1.0.0' } })
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toHaveTextContent('No trigger needs attention'))
    expect(sent.filter((s) => s.url === '/api/v1/triggers?attention=any')).toHaveLength(2)
  })
})

describe('TriggerPanel — Claim beside the not_owner message only', () => {
  const owned = makeTrigger({ owner: 'acct-other', workflow_version: '1.0.0' })

  async function refuseEditWithNotOwner(next: () => Response) {
    let refusals = 0
    routeFetch(() => [owned], (method, url) => {
      if (method === 'GET' && url === '/api/v1/triggers/trig-1') return json(200, owned)
      if (method === 'PUT') return refusals++ === 0 ? json(409, { error: 'x', code: 'not_owner' }) : next()
      return undefined
    })
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    await waitFor(() => expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await screen.findByTestId('trigger-form-claim-btn')
  }

  it('drops the Claim button when the next save fails for another reason', async () => {
    await refuseEditWithNotOwner(() => json(422, { error: 'invalid schedule expression' }))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    expect(screen.queryByTestId('trigger-form-claim-btn')).toBeNull()
    await waitFor(() => expect(screen.getByTestId('trigger-create-error')).toHaveTextContent('invalid schedule expression'))
    expect(screen.queryByTestId('trigger-form-claim-btn')).toBeNull()
  })

  it('drops the Claim button on Cancel', async () => {
    await refuseEditWithNotOwner(() => json(200, owned))
    fireEvent.click(screen.getByRole('button', { name: /^cancel$/i }))
    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    await waitFor(() => expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument())
    expect(screen.queryByTestId('trigger-form-claim-btn')).toBeNull()
  })
})

describe('TriggerPanel — error blocks are alerts', () => {
  it('announces delete, toggle and form-load errors', async () => {
    routeFetch(() => [makeTrigger({ status: 'active' })], (method, url) => {
      if (method === 'DELETE') return json(500, { error: 'trigger is locked' })
      if (method === 'POST' && url.endsWith('/disable')) return json(500, { error: 'busy' })
      if (method === 'GET' && url === '/api/v1/triggers/trig-1') return json(404, { error: 'no' })
      return undefined
    })
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-delete-btn'))
    fireEvent.click(screen.getByTestId('trigger-delete-confirm-btn'))
    expect(await screen.findByTestId('trigger-delete-error')).toHaveAttribute('role', 'alert')
    fireEvent.click(screen.getByTestId('trigger-toggle-btn'))
    expect(await screen.findByTestId('trigger-toggle-error')).toHaveAttribute('role', 'alert')
    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    expect(await screen.findByTestId('trigger-create-error')).toHaveAttribute('role', 'alert')
  })
})

describe('TriggerPanel — claim dialog details', () => {
  it('says when the field holds the current pin, and labels the field', async () => {
    routeFetch(() => [makeTrigger({ owner: 'acct-x', workflow_version: '1.1.0' })])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByTestId('claim-current-pin')).toHaveTextContent(
      'Currently pinned: 1.1.0. Confirming pins the version in the field.',
    )
    expect(within(dialog).getByLabelText(/workflow version/i)).toBe(within(dialog).getByTestId('claim-version-input'))
  })

  it('has no current-pin line when the trigger is not pinned', async () => {
    routeFetch(() => [makeTrigger({ owner: '', attention: ['not_pinned'] })], (method, url) =>
      method === 'GET' && url.startsWith('/api/v1/workflows/') ? json(404, { error: 'no' }) : undefined,
    )
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    expect(screen.queryByTestId('claim-current-pin')).toBeNull()
  })

  it('closes on Escape, but not while the claim request is open', async () => {
    routeFetch(() => [makeTrigger({ owner: 'x', workflow_version: '1.0.0' })], (method, url) =>
      method === 'POST' && url.endsWith('/claim') ? new Promise<Response>(() => {}) : undefined,
    )
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('dialog')).toBeNull()

    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))
    await waitFor(() => expect(screen.getByTestId('claim-confirm-btn')).toBeDisabled())
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.getByRole('dialog')).toBeInTheDocument()
  })
})

// ── Runs in / runs as (Issue #6490) ──────────────────────────────────────────

describe('TriggerPanel — Runs in and Runs as cells', () => {
  it('shows this tenant, all client tenants, chosen tenants (ids when 3 or fewer) and owner or grant', async () => {
    routeFetch(() => [
      makeTrigger({ id: 'a', scope: { mode: 'own' }, authority: { kind: 'owner' } }),
      makeTrigger({ id: 'b', scope: { mode: 'clients' }, authority: { kind: 'grant', grant_id: 'g-1', grant_tenant: 'msp' } }),
      makeTrigger({ id: 'c', scope: { mode: 'tenants', tenants: ['c1', 'c2'] } }),
      makeTrigger({ id: 'd', scope: { mode: 'tenants', tenants: ['c1', 'c2', 'c3', 'c4'] } }),
    ])
    renderTriggerPanel()
    const rows = (await screen.findAllByTestId('trigger-row')) as [HTMLElement, HTMLElement, HTMLElement, HTMLElement]
    const cell = (r: HTMLElement, id: string) => within(r).getByTestId(id)
    expect(cell(rows[0], 'trigger-runs-in')).toHaveTextContent('This tenant')
    expect(cell(rows[0], 'trigger-runs-as')).toHaveTextContent('owner')
    expect(cell(rows[1], 'trigger-runs-in')).toHaveTextContent('All client tenants')
    expect(cell(rows[1], 'trigger-runs-as')).toHaveTextContent('grant g-1')
    expect(cell(rows[2], 'trigger-runs-in')).toHaveTextContent('2 tenants: c1, c2')
    expect(cell(rows[2], 'trigger-runs-in')).toHaveAttribute('title', 'c1, c2')
    expect(cell(rows[3], 'trigger-runs-in')).toHaveTextContent(/^4 tenants$/)
    expect(cell(rows[3], 'trigger-runs-in')).toHaveAttribute('title', 'c1, c2, c3, c4')
  })

  it('renders a controller without scope or authority as before, with no runs and no Open runs', async () => {
    routeFetch(() => [makeTrigger({ last_fire: { at: 'a', outcome: 'started' } })])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    expect(screen.getByTestId('trigger-runs-in')).toHaveTextContent('—')
    expect(screen.getByTestId('trigger-runs-as')).toHaveTextContent('—')
    expect(screen.queryByTestId('trigger-last-fire-runs')).toBeNull()
    expect(screen.queryByTestId('trigger-open-runs')).toBeNull()
  })
})

describe('TriggerPanel — last fire across tenants', () => {
  const fanned = () =>
    makeTrigger({
      scope: { mode: 'clients' },
      last_fire: {
        at: '2026-12-06T09:00:00Z',
        outcome: 'started',
        fanout_id: 'fo-7',
        runs: [
          { tenant: 'client-1', execution_id: 'exec-1' },
          { tenant: 'client-2', error_reason: 'grant_run_refused' },
        ],
        dropped: [{ tenant: 'client-3', reason: 'outside_grant_reach' }],
      },
    })

  it('shows each tenant with its execution or the reason sentence, and dropped tenants', async () => {
    routeFetch(() => [fanned()])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    const runs = screen.getAllByTestId('trigger-last-fire-run')
    expect(runs[0]).toHaveTextContent('client-1: exec-1')
    expect(runs[1]).toHaveTextContent(`client-2: ${triggerReasonSentence('grant_run_refused')}`)
    expect(screen.getByTestId('trigger-last-fire-dropped')).toHaveTextContent(
      `client-3 (${triggerReasonSentence('outside_grant_reach')})`,
    )
  })

  it('opens the shared fan-out panel for the fire\'s fanout_id', async () => {
    const sent = routeFetch(() => [fanned()], (method, url) =>
      method === 'GET' && url === '/api/v1/workflows/fanouts/fo-7'
        ? json(200, {
            fanout_id: 'fo-7',
            workflow_name: 'wf-1',
            version: '1.0.0',
            state: 'complete',
            started_at: '2026-12-06T09:00:00Z',
            targets: [{ tenant_id: 'client-1', status: 'refused', reason: 'TENANT_NOT_FOUND' }],
          })
        : undefined,
    )
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-open-runs'))
    expect(await screen.findByTestId('fanout-table')).toBeInTheDocument()
    expect(sent.some((s) => s.url === '/api/v1/workflows/fanouts/fo-7')).toBe(true)
    expect(screen.getAllByTestId('fanout-row')).toHaveLength(1)
  })
})

// ── Runs in / Runs as on the form and in the claim dialog (Issue #6490) ──────

const OPTS = [
  { id: 'client-1', label: 'Client One (client-1)', parentId: 'msp-a' },
  { id: 'client-2', label: 'Client Two (client-2)', parentId: 'msp-a' },
]

function panelWith(props: { tenantOptions?: typeof OPTS; rootOnly?: boolean; tenantsLoading?: boolean; workflowName?: string }) {
  return (
    <MemoryRouter>
      <AuthProvider>
        <TriggerPanel onClose={vi.fn()} {...props} />
      </AuthProvider>
    </MemoryRouter>
  )
}

const grantList = (grants: object[]) => json(200, { data: { grants, count: grants.length } })
const GRANTS = [
  { id: 'g-ok', name: 'Nightly reads', tenant_id: 'msp-a', expires_at: null, revoked_at: null },
  { id: 'g-revoked', name: 'Old', tenant_id: 'msp-a', expires_at: null, revoked_at: '2026-01-01T00:00:00Z' },
  { id: 'g-expired', name: 'Past', tenant_id: 'msp-a', expires_at: '2020-01-01T00:00:00Z', revoked_at: null },
]

async function openCreate(props: { tenantOptions?: typeof OPTS; rootOnly?: boolean }, grants: () => Response = () => grantList(GRANTS)) {
  const sent = routeFetch(() => [], (method, url) => {
    if (method === 'POST' && url === '/api/v1/triggers') return json(201, makeTrigger())
    if (method === 'GET' && url === '/api/v1/automation/grants') return grants()
    return undefined
  })
  const view = render(panelWith(props))
  await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
  fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
  fireEvent.change(screen.getByTestId('trigger-name-input'), { target: { value: 'n' } })
  fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-1' } })
  fireEvent.change(screen.getByTestId('trigger-version-input'), { target: { value: '1.0.0' } })
  return { sent, view }
}

const createBody = (sent: Sent[]) => posts(sent, '/api/v1/triggers')[0]?.body as Record<string, unknown> | undefined
const runsInValues = (prefix: string) =>
  Array.from((screen.getByTestId(`${prefix}-runs-in-select`) as HTMLSelectElement).options).map((o) => o.textContent)

describe('TriggerPanel — Runs in on create', () => {
  it('sends no scope and no authority for this tenant and the owner', async () => {
    const { sent } = await openCreate({ tenantOptions: OPTS })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(createBody(sent)).toBeDefined())
    expect(createBody(sent)).not.toHaveProperty('scope')
    expect(createBody(sent)).not.toHaveProperty('authority')
  })

  it('sends clients for All client tenants, with the help line', async () => {
    const { sent } = await openCreate({ tenantOptions: OPTS })
    fireEvent.change(screen.getByTestId('trigger-runs-in-select'), { target: { value: 'mode:all' } })
    expect(screen.getByTestId('trigger-runs-in-help')).toHaveTextContent(
      'The trigger starts one run in each tenant, each on its own. A tenant you can no longer act in is left out of that run.',
    )
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(createBody(sent)).toBeDefined())
    expect(createBody(sent)!.scope).toEqual({ mode: 'clients' })
  })

  it('sends the chosen tenants in the order chosen', async () => {
    const { sent } = await openCreate({ tenantOptions: OPTS })
    fireEvent.change(screen.getByTestId('trigger-runs-in-select'), { target: { value: 'mode:chosen' } })
    const boxes = screen.getAllByTestId('trigger-tenant-option')
    fireEvent.click(boxes[1]!)
    fireEvent.click(boxes[0]!)
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(createBody(sent)).toBeDefined())
    expect(createBody(sent)!.scope).toEqual({ mode: 'tenants', tenants: ['client-2', 'client-1'] })
  })

  it('blocks 0 chosen tenants and 201 chosen tenants with nothing sent', async () => {
    const many = Array.from({ length: 201 }, (_, i) => ({ id: `c-${i}`, label: `c-${i}`, parentId: 'msp-a' }))
    const { sent } = await openCreate({ tenantOptions: many })
    fireEvent.change(screen.getByTestId('trigger-runs-in-select'), { target: { value: 'mode:chosen' } })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent('Choose at least one tenant')
    for (const box of screen.getAllByTestId('trigger-tenant-option')) fireEvent.click(box)
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent('Choose at most 200 tenants')
    expect(posts(sent, '/api/v1/triggers')).toHaveLength(0)
  })

  it('offers a root-scoped or root-tenant user only This tenant, with the reason', async () => {
    await openCreate({ tenantOptions: OPTS, rootOnly: true })
    expect(runsInValues('trigger')).toEqual(['This tenant'])
    expect(screen.getByTestId('trigger-runs-in-root')).toHaveTextContent(/runs only in its own tenant/)
  })

  it('names a chosen tenant that leaves the list before saving removes it', async () => {
    const { sent, view } = await openCreate({ tenantOptions: OPTS })
    fireEvent.change(screen.getByTestId('trigger-runs-in-select'), { target: { value: 'mode:chosen' } })
    for (const box of screen.getAllByTestId('trigger-tenant-option')) fireEvent.click(box)
    view.rerender(panelWith({ tenantOptions: [OPTS[0]!] }))
    expect(screen.getAllByTestId('trigger-tenant-option')).toHaveLength(1)
    expect(screen.getByTestId('trigger-tenants-missing')).toHaveTextContent(
      '1 tenant of this trigger is not in your tenant list: client-2. Saving removes it from where it runs.',
    )
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(createBody(sent)).toBeDefined())
    expect(createBody(sent)!.scope).toEqual({ mode: 'tenants', tenants: ['client-1'] })
  })
})

describe('TriggerPanel — Runs as on create', () => {
  it('lists only grants that are neither revoked nor expired, and sends the chosen grant', async () => {
    const { sent } = await openCreate({})
    fireEvent.change(screen.getByTestId('trigger-runs-as-select'), { target: { value: 'grant' } })
    expect(screen.getByTestId('trigger-grant-help')).toHaveTextContent(
      'Runs under a grant can only read and run pre-approved scripts and workflows. The grant must reach every tenant the trigger runs in.',
    )
    await waitFor(() => expect(screen.getByTestId('trigger-grant-select')).not.toBeDisabled())
    const labels = Array.from((screen.getByTestId('trigger-grant-select') as HTMLSelectElement).options).map((o) => o.textContent)
    expect(labels).toEqual(['Choose a grant', 'Nightly reads (g-ok)'])
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent('Choose an automation grant')
    fireEvent.change(screen.getByTestId('trigger-grant-select'), { target: { value: 'g-ok' } })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(createBody(sent)).toBeDefined())
    expect(createBody(sent)!.authority).toEqual({ kind: 'grant', grant_id: 'g-ok' })
    expect(createBody(sent)).not.toHaveProperty('scope')
  })

  it('falls back to Me (the owner) with a notice when the grants cannot be listed', async () => {
    const { sent } = await openCreate({}, () => json(403, { error: 'forbidden' }))
    fireEvent.change(screen.getByTestId('trigger-runs-as-select'), { target: { value: 'grant' } })
    expect(await screen.findByTestId('trigger-grants-unavailable')).toHaveTextContent(/could not be listed/)
    expect(screen.getByTestId('trigger-runs-as-select')).toHaveValue('owner')
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(createBody(sent)).toBeDefined())
    expect(createBody(sent)).not.toHaveProperty('authority')
  })
})

describe('TriggerPanel — set-up refusals for scope and grant', () => {
  const codes: [number, string][] = [
    [400, 'scope_mode_invalid'],
    [400, 'scope_tenants_empty'],
    [400, 'scope_tenants_too_many'],
    [400, 'scope_tenant_duplicate'],
    [400, 'scope_tenants_unexpected'],
    [400, 'scope_root_unsupported'],
    [404, 'scope_tenant_unavailable'],
    [404, 'grant_unavailable'],
    [400, 'version_not_approved'],
  ]

  it.each(codes)('shows the sentence of a %i %s in an alert', async (status, code) => {
    routeFetch(() => [], (method, url) =>
      method === 'POST' && url === '/api/v1/triggers' ? json(status, { error: 'server words', code }) : undefined,
    )
    render(panelWith({}))
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    fireEvent.change(screen.getByTestId('trigger-name-input'), { target: { value: 'n' } })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-1' } })
    fireEvent.change(screen.getByTestId('trigger-version-input'), { target: { value: '1.0.0' } })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(triggerReasonSentence(code))
  })
})

describe('TriggerPanel — claim sets its own scope and authority', () => {
  const grantTrigger = () =>
    makeTrigger({ owner: 'acct-x', workflow_version: '1.0.0', scope: { mode: 'clients' }, authority: { kind: 'grant', grant_id: 'g-prev' } })

  it('defaults to own and owner (not the previous owner\'s), says so, and sends neither', async () => {
    const sent = routeFetch(() => [grantTrigger()], (method, url) =>
      method === 'POST' && url.endsWith('/claim') ? json(200, grantTrigger()) : undefined,
    )
    render(panelWith({ tenantOptions: OPTS }))
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    expect(screen.getByTestId('claim-summary')).toHaveTextContent('Runs in: This tenant · Runs as: Me (the owner)')
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))
    await waitFor(() => expect(posts(sent, '/api/v1/triggers/trig-1/claim')).toHaveLength(1))
    expect(posts(sent, '/api/v1/triggers/trig-1/claim')[0]!.body).toEqual({ workflow_version: '1.0.0' })
  })

  it('sends the chosen scope and grant, and the summary names them', async () => {
    const sent = routeFetch(() => [grantTrigger()], (method, url) => {
      if (method === 'GET' && url === '/api/v1/automation/grants') return grantList(GRANTS)
      if (method === 'POST' && url.endsWith('/claim')) return json(200, grantTrigger())
      return undefined
    })
    render(panelWith({ tenantOptions: OPTS }))
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    fireEvent.change(screen.getByTestId('claim-runs-in-select'), { target: { value: 'mode:all' } })
    fireEvent.change(screen.getByTestId('claim-runs-as-select'), { target: { value: 'grant' } })
    await waitFor(() => expect(screen.getByTestId('claim-grant-select')).not.toBeDisabled())
    fireEvent.change(screen.getByTestId('claim-grant-select'), { target: { value: 'g-ok' } })
    expect(screen.getByTestId('claim-summary')).toHaveTextContent('Runs in: All client tenants · Runs as: grant g-ok')
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))
    await waitFor(() => expect(posts(sent, '/api/v1/triggers/trig-1/claim')).toHaveLength(1))
    expect(posts(sent, '/api/v1/triggers/trig-1/claim')[0]!.body).toEqual({
      workflow_version: '1.0.0',
      scope: { mode: 'clients' },
      authority: { kind: 'grant', grant_id: 'g-ok' },
    })
  })
})

// ── The form shows exactly the scope and authority it sends (Issue #6490) ────

const putBody = (sent: Sent[]) =>
  sent.find((x) => x.method === 'PUT' && x.url === '/api/v1/triggers/trig-1')?.body as Record<string, unknown> | undefined

/* Opens the edit form of `stored` (GET /triggers/trig-1 answers it); PUT answers 200. */
async function openEdit(
  stored: Record<string, unknown>,
  props: Parameters<typeof panelWith>[0],
  grants: () => Response = () => grantList(GRANTS),
) {
  const sent = routeFetch(() => [stored], (method, url) => {
    if (method === 'GET' && url === '/api/v1/triggers/trig-1') return json(200, stored)
    if (method === 'PUT' && url === '/api/v1/triggers/trig-1') return json(200, stored)
    if (method === 'GET' && url === '/api/v1/automation/grants') return grants()
    return undefined
  })
  const view = render(panelWith(props))
  await screen.findAllByTestId('trigger-row')
  fireEvent.click(screen.getByTestId('trigger-edit-btn'))
  await waitFor(() => expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument())
  return { sent, view }
}

const base = { owner: 'me', workflow_version: '1.0.0', type: 'manual', description: undefined }
const expectedPut = (extra: Record<string, unknown>) => ({
  name: 'Daily sync',
  type: 'manual',
  workflow_name: 'wf-1',
  workflow_version: '1.0.0',
  ...extra,
})

async function save(sent: Sent[]) {
  fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
  await waitFor(() => expect(putBody(sent)).toBeDefined())
  return putBody(sent)
}

describe('TriggerPanel — edit sends exactly what it shows', () => {
  it('a tenants trigger switched to This tenant sends no scope', async () => {
    const { sent } = await openEdit(makeTrigger({ ...base, scope: { mode: 'tenants', tenants: ['client-1'] } }), { tenantOptions: OPTS })
    fireEvent.change(screen.getByTestId('trigger-runs-in-select'), { target: { value: '' } })
    expect(await save(sent)).toEqual(expectedPut({}))
  })

  it('a grant trigger switched to the owner sends no authority', async () => {
    const { sent } = await openEdit(makeTrigger({ ...base, authority: { kind: 'grant', grant_id: 'g-ok' } }), { tenantOptions: OPTS })
    await waitFor(() => expect(screen.getByTestId('trigger-grant-select')).toHaveValue('g-ok'))
    fireEvent.change(screen.getByTestId('trigger-runs-as-select'), { target: { value: 'owner' } })
    expect(await save(sent)).toEqual(expectedPut({}))
  })

  it('from the builder (no tenant list) shows a clients scope read-only and keeps it', async () => {
    const { sent } = await openEdit(makeTrigger({ ...base, scope: { mode: 'clients' } }), {})
    expect(screen.getByTestId('trigger-runs-in-readonly')).toHaveTextContent('All client tenants')
    expect(screen.getByTestId('trigger-runs-in-readonly-help')).toHaveTextContent(
      "Where this trigger runs can be changed from the workflow's Schedule tab in the workflow list.",
    )
    expect(screen.queryByTestId('trigger-runs-in-select')).toBeNull()
    expect(await save(sent)).toEqual(expectedPut({ scope: { mode: 'clients' } }))
  })

  it('from the builder a tenants trigger can be renamed and keeps its tenants', async () => {
    const { sent } = await openEdit(makeTrigger({ ...base, scope: { mode: 'tenants', tenants: ['c-9', 'c-8'] } }), {})
    expect(screen.getByTestId('trigger-runs-in-readonly')).toHaveTextContent('2 tenants: c-9, c-8')
    fireEvent.change(screen.getByTestId('trigger-name-input'), { target: { value: 'Renamed' } })
    expect(await save(sent)).toEqual({ ...expectedPut({ scope: { mode: 'tenants', tenants: ['c-9', 'c-8'] } }), name: 'Renamed' })
  })

  it('shows a mode the console does not know as sent, read-only, and sends it unchanged', async () => {
    const { sent } = await openEdit(makeTrigger({ ...base, scope: { mode: 'regions' } }), { tenantOptions: OPTS })
    expect(screen.getByTestId('trigger-runs-in-readonly')).toHaveTextContent('regions')
    expect(await save(sent)).toEqual(expectedPut({ scope: { mode: 'regions' } }))
  })

  it('shows a grant that is no longer usable and blocks the save until it is changed', async () => {
    const { sent } = await openEdit(makeTrigger({ ...base, authority: { kind: 'grant', grant_id: 'g-revoked' } }), { tenantOptions: OPTS })
    const select = (await screen.findByTestId('trigger-grant-select')) as HTMLSelectElement
    await waitFor(() => expect(select).not.toBeDisabled())
    expect(select).toHaveValue('g-revoked')
    expect(select.selectedOptions[0]!.textContent).toBe('g-revoked (not usable: revoked, expired or not visible to you)')
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() =>
      expect(screen.getByTestId('trigger-create-error')).toHaveTextContent(
        "This trigger's automation grant can no longer be used. Choose another grant, or Me (the owner).",
      ),
    )
    expect(putBody(sent)).toBeUndefined()
    fireEvent.change(select, { target: { value: 'g-ok' } })
    expect(await save(sent)).toEqual(expectedPut({ authority: { kind: 'grant', grant_id: 'g-ok' } }))
  })

  it('names stored tenants not in the list, then sends the narrower list', async () => {
    const { sent } = await openEdit(
      makeTrigger({ ...base, scope: { mode: 'tenants', tenants: ['client-1', 'gone-1', 'gone-2'] } }),
      { tenantOptions: OPTS },
    )
    const notice = screen.getByTestId('trigger-tenants-missing')
    expect(notice).toHaveAttribute('role', 'status')
    expect(notice).toHaveTextContent(
      '2 tenants of this trigger are not in your tenant list: gone-1, gone-2. Saving removes them from where it runs.',
    )
    expect(await save(sent)).toEqual(expectedPut({ scope: { mode: 'tenants', tenants: ['client-1'] } }))
  })

  it('when none of the stored tenants is left, names them and blocks the save', async () => {
    const { sent } = await openEdit(makeTrigger({ ...base, scope: { mode: 'tenants', tenants: ['gone-1'] } }), { tenantOptions: OPTS })
    expect(screen.getByTestId('trigger-tenants-missing')).toHaveTextContent('gone-1')
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent('Choose at least one tenant')
    expect(putBody(sent)).toBeUndefined()
  })

  it('keeps a stored grant when the grant list cannot be read, and sends it unchanged', async () => {
    const { sent } = await openEdit(
      makeTrigger({ ...base, authority: { kind: 'grant', grant_id: 'g-ok' } }),
      { tenantOptions: OPTS },
      () => json(500, { error: 'down' }),
    )
    expect(await screen.findByTestId('trigger-grants-unchecked')).toHaveTextContent(
      'Automation grants could not be read. The trigger stays bound to its current grant.',
    )
    const select = screen.getByTestId('trigger-grant-select') as HTMLSelectElement
    expect(select.selectedOptions[0]!.textContent).toBe('g-ok (could not be checked)')
    expect(screen.getByTestId('trigger-runs-as-select')).toHaveValue('grant')
    expect(await save(sent)).toEqual(expectedPut({ authority: { kind: 'grant', grant_id: 'g-ok' } }))
  })
})

describe('TriggerPanel — create while the tenant list is loading', () => {
  it('disables the scope control and the save, and sends nothing', async () => {
    const sent = routeFetch(() => [])
    render(panelWith({ tenantOptions: [], tenantsLoading: true }))
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    fireEvent.change(screen.getByTestId('trigger-name-input'), { target: { value: 'n' } })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-1' } })
    fireEvent.change(screen.getByTestId('trigger-version-input'), { target: { value: '1.0.0' } })
    expect(screen.getByTestId('trigger-runs-in-select')).toBeDisabled()
    expect(screen.getByTestId('trigger-create-submit-btn')).toBeDisabled()
    act(() => screen.getByTestId('trigger-create-submit-btn').click())
    expect(posts(sent, '/api/v1/triggers')).toHaveLength(0)
  })
})

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function sentBody(method: string): Record<string, unknown> {
  const call = fetchMock.mock.calls.find(([, opts]) => (opts as RequestInit)?.method === method)
  expect(call).toBeDefined()
  return JSON.parse(String((call?.[1] as RequestInit).body)) as Record<string, unknown>
}

const grantedTrigger = {
  ...makeTrigger(),
  workflow_version: '1.0.0',
  setup_grant: { permissions: ['workflow:read', 'device:read'], set_by: 'acct-9', set_at: '2026-03-01T10:00:00Z' },
}

async function openEditOf(trigger: object) {
  fetchMock.mockResolvedValueOnce(makeTriggersResponse([trigger]))
  renderTriggerPanel()
  await waitFor(() => expect(screen.getByTestId('trigger-table')).toBeInTheDocument())
  fetchMock.mockResolvedValueOnce(jsonResponse(trigger))
  fireEvent.click(screen.getByTestId('trigger-edit-btn'))
  await waitFor(() => expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument())
}

describe('TriggerPanel — set-up grant (script API access)', () => {
  it('shows who set the grant and when, and marks the row', async () => {
    await openEditOf(grantedTrigger)
    expect(screen.getByTestId('trigger-setup-grant-stamp')).toHaveTextContent('Set by acct-9 at 2026-03-01T10:00:00Z')
    expect(screen.getAllByTestId('trigger-setup-grant-permission').map((e) => e.textContent)).toEqual([
      'workflow:read',
      'device:read',
    ])
    expect(screen.getByTestId('trigger-setup-grant-marker')).toHaveTextContent('set-up grant: 2')
  })

  it('sends the stored permissions back on an unchanged edit', async () => {
    await openEditOf(grantedTrigger)
    fetchMock.mockResolvedValueOnce(jsonResponse(grantedTrigger))
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([grantedTrigger]))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(screen.queryByTestId('trigger-create-form')).toBeNull())
    expect(sentBody('PUT').setup_grant).toEqual({ permissions: ['workflow:read', 'device:read'] })
  })

  it('adds and removes permissions and sends the changed list', async () => {
    await openEditOf(grantedTrigger)
    fireEvent.click(screen.getAllByTestId('trigger-setup-grant-remove')[0]!)
    fireEvent.change(screen.getByTestId('trigger-setup-grant-input'), { target: { value: 'script:read' } })
    fireEvent.click(screen.getByTestId('trigger-setup-grant-add'))
    fetchMock.mockResolvedValueOnce(jsonResponse(grantedTrigger))
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([grantedTrigger]))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(screen.queryByTestId('trigger-create-form')).toBeNull())
    expect(sentBody('PUT').setup_grant).toEqual({ permissions: ['device:read', 'script:read'] })
  })

  it('sends no setup_grant once every permission is removed', async () => {
    await openEditOf(grantedTrigger)
    fireEvent.click(screen.getAllByTestId('trigger-setup-grant-remove')[0]!)
    fireEvent.click(screen.getAllByTestId('trigger-setup-grant-remove')[0]!)
    expect(screen.getByTestId('trigger-setup-grant-none')).toBeInTheDocument()
    fetchMock.mockResolvedValueOnce(jsonResponse(grantedTrigger))
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([grantedTrigger]))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(screen.queryByTestId('trigger-create-form')).toBeNull())
    expect('setup_grant' in sentBody('PUT')).toBe(false)
  })

  it('refuses a blank, spaced or repeated permission id and one past 32', async () => {
    await openEditOf(grantedTrigger)
    const input = screen.getByTestId('trigger-setup-grant-input')
    const add = screen.getByTestId('trigger-setup-grant-add')
    fireEvent.click(add)
    expect(screen.getByTestId('trigger-setup-grant-problem')).toHaveTextContent('Type a permission id')
    fireEvent.change(input, { target: { value: 'a b' } })
    fireEvent.click(add)
    expect(screen.getByTestId('trigger-setup-grant-problem')).toHaveTextContent('no spaces')
    fireEvent.change(input, { target: { value: 'device:read' } })
    fireEvent.click(add)
    expect(screen.getByTestId('trigger-setup-grant-problem')).toHaveTextContent('already listed')
    for (let i = 0; i < 30; i++) {
      fireEvent.change(input, { target: { value: `p:${i}` } })
      fireEvent.click(add)
    }
    fireEvent.change(input, { target: { value: 'one:more' } })
    fireEvent.click(add)
    expect(screen.getByTestId('trigger-setup-grant-problem')).toHaveTextContent('at most 32')
  })

  it('creates a trigger with the typed permissions', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([]))
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: /new trigger/i }))
    await waitFor(() => expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument())
    fireEvent.change(screen.getByTestId('trigger-name-input'), { target: { value: 'n' } })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-1' } })
    fireEvent.change(screen.getByTestId('trigger-version-input'), { target: { value: '1.0.0' } })
    fireEvent.change(screen.getByTestId('trigger-setup-grant-input'), { target: { value: 'device:read' } })
    fireEvent.click(screen.getByTestId('trigger-setup-grant-add'))
    fetchMock.mockResolvedValueOnce(jsonResponse(makeTrigger(), 201))
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([]))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(screen.queryByTestId('trigger-create-form')).toBeNull())
    expect(sentBody('POST').setup_grant).toEqual({ permissions: ['device:read'] })
  })

  it('shows a refusal reason in plain words and keeps the form open', async () => {
    await openEditOf(grantedTrigger)
    fetchMock.mockResolvedValueOnce(jsonResponse({ error: 'x', code: 'setup_grant_never_list' }, 403))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(screen.getByTestId('trigger-create-error')).toBeInTheDocument())
    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent(/can never be in a set-up grant/i)
    expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument()
  })

  it('has a plain sentence for every setup grant reason code', () => {
    for (const code of [
      'setup_grant_too_many',
      'setup_grant_permission_invalid',
      'setup_grant_with_grant_authority',
      'setup_grant_unknown_permission',
      'setup_grant_never_list',
      'setup_grant_needs_presence',
      'setup_grant_permission_held',
      'setup_grant_permission_missing',
      'setup_grant_unavailable',
      'setup_grant_owner_only',
    ]) {
      expect(triggerReasonSentence(code)).not.toBe(code)
    }
  })

  it('claims with the permissions typed in the claim dialog', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([grantedTrigger]))
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    fireEvent.change(screen.getByTestId('claim-setup-grant-input'), { target: { value: 'device:read' } })
    fireEvent.click(screen.getByTestId('claim-setup-grant-add'))
    fetchMock.mockResolvedValueOnce(jsonResponse(grantedTrigger))
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))
    await waitFor(() => expect(screen.queryByTestId('claim-confirm-btn')).toBeNull())
    const body = sentBody('POST')
    expect(body.workflow_version).toBe('1.0.0')
    expect(body.setup_grant).toEqual({ permissions: ['device:read'] })
  })
})

// ── Set-up grant edits never drop a grant silently (Epic #6621) ──────────────

const storedGrant = { permissions: ['workflow:read', 'device:read'], set_by: 'acct-9', set_at: '2026-03-01T10:00:00Z' }
const grantedStored = makeTrigger({ ...base, setup_grant: storedGrant })
const shownPermissions = () => screen.getAllByTestId('trigger-setup-grant-permission').map((e) => e.textContent)

async function switchToGrant(grantId: string) {
  fireEvent.change(screen.getByTestId('trigger-runs-as-select'), { target: { value: 'grant' } })
  await waitFor(() => expect(screen.getByTestId('trigger-grant-select')).not.toBeDisabled())
  fireEvent.change(screen.getByTestId('trigger-grant-select'), { target: { value: grantId } })
}

describe('TriggerPanel — switching Runs as to a grant with a stored set-up grant', () => {
  it('keeps showing the stored list and who set it, says saving removes it, and refuses the save', async () => {
    const { sent } = await openEdit(grantedStored, { tenantOptions: OPTS })
    await switchToGrant('g-ok')
    expect(shownPermissions()).toEqual(['workflow:read', 'device:read'])
    expect(screen.getByTestId('trigger-setup-grant-stamp')).toHaveTextContent('Set by acct-9 at 2026-03-01T10:00:00Z')
    expect(screen.getByTestId('trigger-setup-grant-blocked-stored')).toHaveTextContent(
      'A trigger that runs as an automation grant cannot have a set-up grant: saving would remove this one.',
    )
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent(/Remove set-up grant/)
    expect(putBody(sent)).toBeUndefined()
  })

  it('saves the grant authority with no set-up grant only after Remove set-up grant is used', async () => {
    const { sent } = await openEdit(grantedStored, { tenantOptions: OPTS })
    await switchToGrant('g-ok')
    fireEvent.click(screen.getByRole('button', { name: 'Remove set-up grant' }))
    expect(screen.queryByTestId('trigger-setup-grant-permission')).toBeNull()
    expect(screen.getByTestId('trigger-setup-grant-removed')).toHaveTextContent(
      'Saving removes the set-up grant set by acct-9 at 2026-03-01T10:00:00Z.',
    )
    const put = await save(sent)
    expect(put).toEqual(expectedPut({ authority: { kind: 'grant', grant_id: 'g-ok' } }))
    expect(put).not.toHaveProperty('setup_grant')
  })

  it('switching back to Me (the owner) keeps the stored grant and sends it', async () => {
    const { sent } = await openEdit(grantedStored, { tenantOptions: OPTS })
    await switchToGrant('g-ok')
    fireEvent.change(screen.getByTestId('trigger-runs-as-select'), { target: { value: 'owner' } })
    expect(await save(sent)).toEqual(expectedPut({ setup_grant: { permissions: ['workflow:read', 'device:read'] } }))
  })

  it('refuses a claim as a grant while permissions are listed in the claim dialog', async () => {
    const sent = routeFetch(() => [grantedStored], (method, url) => {
      if (method === 'GET' && url === '/api/v1/automation/grants') return grantList(GRANTS)
      if (method === 'POST' && url === '/api/v1/triggers/trig-1/claim') return json(200, grantedStored)
      return undefined
    })
    render(panelWith({ tenantOptions: OPTS }))
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    fireEvent.change(screen.getByTestId('claim-setup-grant-input'), { target: { value: 'device:read' } })
    fireEvent.click(screen.getByTestId('claim-setup-grant-add'))
    fireEvent.change(screen.getByTestId('claim-runs-as-select'), { target: { value: 'grant' } })
    await waitFor(() => expect(screen.getByTestId('claim-grant-select')).not.toBeDisabled())
    fireEvent.change(screen.getByTestId('claim-grant-select'), { target: { value: 'g-ok' } })
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))
    expect(screen.getByTestId('claim-error')).toHaveTextContent(/Remove set-up grant/)
    expect(posts(sent, '/api/v1/triggers/trig-1/claim')).toHaveLength(0)
  })
})

describe('TriggerPanel — a typed permission that was not added', () => {
  it('is added on Save when it passes the same checks', async () => {
    const { sent } = await openEdit(grantedStored, { tenantOptions: OPTS })
    fireEvent.change(screen.getByTestId('trigger-setup-grant-input'), { target: { value: ' script:read ' } })
    expect(await save(sent)).toEqual(
      expectedPut({ setup_grant: { permissions: ['workflow:read', 'device:read', 'script:read'] } }),
    )
  })

  it('blocks Save with the problem when it fails the checks, and sends nothing', async () => {
    const { sent } = await openEdit(grantedStored, { tenantOptions: OPTS })
    fireEvent.change(screen.getByTestId('trigger-setup-grant-input'), { target: { value: 'device:read' } })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent('device:read is already listed.')
    fireEvent.change(screen.getByTestId('trigger-setup-grant-input'), { target: { value: 'a b' } })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    expect(screen.getByTestId('trigger-create-error')).toHaveTextContent('no spaces')
    expect(putBody(sent)).toBeUndefined()
  })

  it('is added on Claim', async () => {
    const sent = routeFetch(() => [grantedStored], (method, url) => {
      if (method === 'POST' && url === '/api/v1/triggers/trig-1/claim') return json(200, grantedStored)
      return undefined
    })
    render(panelWith({ tenantOptions: OPTS }))
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    fireEvent.change(screen.getByTestId('claim-setup-grant-input'), { target: { value: 'device:read' } })
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))
    await waitFor(() => expect(posts(sent, '/api/v1/triggers/trig-1/claim')).toHaveLength(1))
    const body = posts(sent, '/api/v1/triggers/trig-1/claim')[0]!.body as Record<string, unknown>
    expect(body.setup_grant).toEqual({ permissions: ['device:read'] })
  })
})

describe('TriggerPanel — the set-up grant stamp follows the list', () => {
  it('says saving keeps the list while it is unchanged, and that saving re-stamps it once it differs', async () => {
    await openEdit(grantedStored, { tenantOptions: OPTS })
    const stamp = () => screen.getByTestId('trigger-setup-grant-stamp')
    expect(stamp()).toHaveTextContent('Set by acct-9 at 2026-03-01T10:00:00Z. Saving keeps this list.')
    fireEvent.click(screen.getAllByTestId('trigger-setup-grant-remove')[0]!)
    expect(stamp()).not.toHaveTextContent('Saving keeps this list')
    expect(stamp()).toHaveTextContent('You changed the list: saving stores the new list as set by you, now.')
    // The same permissions in another order are the same list.
    fireEvent.change(screen.getByTestId('trigger-setup-grant-input'), { target: { value: 'workflow:read' } })
    fireEvent.click(screen.getByTestId('trigger-setup-grant-add'))
    expect(stamp()).toHaveTextContent('Saving keeps this list.')
    fireEvent.click(screen.getAllByTestId('trigger-setup-grant-remove')[0]!)
    fireEvent.click(screen.getAllByTestId('trigger-setup-grant-remove')[0]!)
    expect(stamp()).toHaveTextContent('You removed every permission: saving removes the set-up grant.')
  })
})

describe('TriggerPanel — set-up grant field accessibility', () => {
  const labelsPointAtElements = () => {
    for (const label of Array.from(document.querySelectorAll('label[for]'))) {
      expect(document.getElementById(label.getAttribute('for')!)).not.toBeNull()
    }
  }

  it('ties the help, the stamp and the problem to the input', async () => {
    await openEdit(grantedStored, { tenantOptions: OPTS })
    const input = screen.getByTestId('trigger-setup-grant-input')
    const described = () => (input.getAttribute('aria-describedby') ?? '').split(' ').map((id) => document.getElementById(id))
    expect(described()).toContain(screen.getByTestId('trigger-setup-grant-help'))
    expect(described()).toContain(screen.getByTestId('trigger-setup-grant-stamp'))
    expect(input).not.toHaveAttribute('aria-invalid')
    fireEvent.click(screen.getByTestId('trigger-setup-grant-add'))
    expect(described()).toContain(screen.getByTestId('trigger-setup-grant-problem'))
    expect(input).toHaveAttribute('aria-invalid', 'true')
    expect(screen.getByLabelText('Set-up grant')).toBe(input)
    labelsPointAtElements()
  })

  it('has no label pointing at a missing input while the trigger runs as a grant', async () => {
    await openEdit(grantedStored, { tenantOptions: OPTS })
    await switchToGrant('g-ok')
    expect(screen.queryByTestId('trigger-setup-grant-input')).toBeNull()
    labelsPointAtElements()
  })
})

describe('TriggerPanel — edit prefill of the set-up grant', () => {
  it('an edit of a trigger with a grant sends the grant back unchanged', async () => {
    const { sent } = await openEdit(grantedStored, { tenantOptions: OPTS })
    expect(shownPermissions()).toEqual(['workflow:read', 'device:read'])
    expect(await save(sent)).toEqual(expectedPut({ setup_grant: { permissions: ['workflow:read', 'device:read'] } }))
  })

  it('refuses to open the edit of a trigger whose set-up grant cannot be read', async () => {
    const stored = makeTrigger({ ...base, setup_grant: { permissions: 'workflow:read' } })
    const sent = routeFetch(() => [stored], (method, url) => {
      if (method === 'GET' && url === '/api/v1/triggers/trig-1') return json(200, stored)
      return undefined
    })
    render(panelWith({ tenantOptions: OPTS }))
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    await waitFor(() =>
      expect(screen.getByText("This trigger's set-up grant could not be read, so it cannot be edited here.")).toBeInTheDocument(),
    )
    expect(screen.queryByTestId('trigger-create-form')).toBeNull()
    expect(sent.some((s) => s.method === 'PUT')).toBe(false)
  })
})
