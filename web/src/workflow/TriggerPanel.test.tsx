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

/* The values the form's Type field offers. */
function typesOffered(): string[] {
  const select = screen.getByTestId<HTMLSelectElement>('trigger-type-select')
  return Array.from(select.options, (o) => o.value)
}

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

  it('offers a new trigger only the types the form can set up', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([]))
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    expect(typesOffered()).toEqual(['schedule', 'webhook', 'manual'])
  })

  it('offers siem only while a stored siem trigger is edited', async () => {
    const siem = makeTrigger({ id: 't-siem', name: 'logins', type: 'siem', siem: { event_types: ['login'] } })
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([siem]))
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-table')).toHaveTextContent('siem'))
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(siem), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    await waitFor(() => expect(screen.getByTestId('trigger-type-select')).toHaveValue('siem'))
    expect(typesOffered()).toEqual(['schedule', 'webhook', 'manual', 'siem'])

    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    expect(screen.getByTestId('trigger-type-select')).toHaveValue('manual')
    expect(typesOffered()).toEqual(['schedule', 'webhook', 'manual'])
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
    fireEvent.change(screen.getByLabelText('Time zone'), { target: { value: 'Europe/Berlin' } })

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
    expect(body.schedule).toEqual({ cron_expression: '0 * * * *', timezone: 'Europe/Berlin', enabled: true })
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
    expect((body.webhook as Record<string, unknown>)?.enabled).toBe(true)
    expect((body.webhook as Record<string, unknown>)?.authentication).toBeUndefined()
  })
})

describe('TriggerPanel — edit', () => {
  it('sends the stored webhook back whole with an edit: authentication, limits and enabled as stored', async () => {
    const webhook = {
      path: '/hooks/a', enabled: false, method: ['POST'], allowed_ips: ['10.0.0.0/8'],
      authentication: { type: 'hmac', secret: 'stored-secret', signature_header: 'X-Sig' },
      payload_validation: { required_fields: ['id'] }, rate_limit: { requests_per_minute: 5 },
    }
    const stored = makeTrigger({ type: 'webhook', webhook, variables: { targets: 'all' } })
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([stored]))
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-table')).toBeInTheDocument())
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(stored), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    await waitFor(() => expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument())
    fireEvent.change(screen.getByTestId('trigger-webhook-path-input'), { target: { value: '/hooks/b' } })
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(stored), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([stored]))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(screen.queryByTestId('trigger-create-form')).toBeNull())
    const putCall = fetchMock.mock.calls.find(([, opts]) => (opts as RequestInit)?.method === 'PUT')
    const body = JSON.parse((putCall![1] as RequestInit).body as string) as Record<string, unknown>
    expect(body.webhook).toEqual({ ...webhook, path: '/hooks/b' })
    expect(body.variables).toEqual({ targets: 'all' })
  })

  it('sends the settings the form does not show back as stored, and nothing the controller sets', async () => {
    const hidden = {
      workflow_path: 'a/b',
      timeout: 60_000_000_000,
      concurrency: { max_concurrent: 1 },
      conditions: [{ type: 'field', field: 'user' }],
      error_handling: { on_error: 'pause', max_consecutive_failures: 3 },
      monitoring: { log_level: 'debug', enabled: true },
      tags: ['nightly'],
      siem: { event_types: ['login'], window_size: 60_000_000_000, enabled: true },
    }
    const stored = makeTrigger({ type: 'siem', last_disabled_at: '2026-01-01T00:00:00Z', ...hidden })
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([stored]))
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-table')).toBeInTheDocument())
    const answer = () =>
      new Response(JSON.stringify(stored), { status: 200, headers: { 'Content-Type': 'application/json' } })
    fetchMock.mockResolvedValueOnce(answer())
    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    await waitFor(() => expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument())
    fetchMock.mockResolvedValueOnce(answer())
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([stored]))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(screen.queryByTestId('trigger-create-form')).toBeNull())
    const putCall = fetchMock.mock.calls.find(([, opts]) => (opts as RequestInit)?.method === 'PUT')
    const body = JSON.parse((putCall![1] as RequestInit).body as string) as Record<string, unknown>
    expect(body).toMatchObject(hidden)
    expect(body).not.toHaveProperty('last_disabled_at')
    expect(body).not.toHaveProperty('id')
  })

  it('sends the stored inputs and schedule back with an edit, enabled as stored', async () => {
    const stored = makeTrigger({
      type: 'schedule',
      schedule: { cron_expression: '0 2 * * *', timezone: 'Europe/Berlin', enabled: false },
      variables: { targets: 'tag:web', param_zone: 'eu' },
    })
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([stored]))
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-table')).toBeInTheDocument())
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(stored), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    await waitFor(() => expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument())
    fireEvent.change(screen.getByTestId('trigger-schedule-expression-input'), { target: { value: '0 3 * * *' } })
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(stored), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([stored]))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(screen.queryByTestId('trigger-create-form')).toBeNull())
    const putCall = fetchMock.mock.calls.find(([, opts]) => (opts as RequestInit)?.method === 'PUT')
    expect(putCall).toBeDefined()
    const body = JSON.parse((putCall![1] as RequestInit).body as string) as Record<string, unknown>
    expect(body.variables).toEqual({ targets: 'tag:web', param_zone: 'eu' })
    expect(body.schedule).toEqual({ cron_expression: '0 3 * * *', timezone: 'Europe/Berlin', enabled: false })
  })

  it('says that a schedule is off, shows no next run, and turns it on with an edit', async () => {
    const stored = makeTrigger({
      type: 'schedule', status: 'active', owner: 'a', workflow_version: '1.0.0', attention: ['schedule_off'],
      schedule: { cron_expression: '0 2 * * *', enabled: false, max_runs: 3 },
    })
    const sent = routeFetch(() => [stored], (_method, url) => (url.endsWith('/trig-1') ? json(200, stored) : undefined))
    renderTriggerPanel()
    expect(await screen.findByTestId('trigger-attention')).toHaveTextContent(/^Schedule is off: no run starts at its times\. To turn it on, edit the trigger\.$/)
    expect(screen.queryByText(/Next run/)).toBeNull()
    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    const on = await screen.findByLabelText(/Schedule is on/)
    expect(on).not.toBeChecked()
    fireEvent.click(on)
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(screen.queryByTestId('trigger-create-form')).toBeNull())
    const put = sent.find((r) => r.method === 'PUT')!
    expect((put.body as Record<string, unknown>).schedule).toEqual({ cron_expression: '0 2 * * *', enabled: true, max_runs: 3 })
  })

  it.each([
    { name: 'another time zone', typed: ' Europe/Berlin ', want: { cron_expression: '0 2 * * *', timezone: 'Europe/Berlin', enabled: true } },
    { name: 'no time zone (UTC)', typed: '', want: { cron_expression: '0 2 * * *', enabled: true } },
  ])('repairs a schedule with a wrong time zone: $name', async ({ typed, want }) => {
    const stored = makeTrigger({
      type: 'schedule',
      status: 'error',
      schedule: { cron_expression: '0 2 * * *', timezone: 'Europe/Nowhere', enabled: true },
    })
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([stored]))
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-table')).toBeInTheDocument())
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(stored), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
    fireEvent.click(screen.getByTestId('trigger-edit-btn'))
    await waitFor(() => expect(screen.getByTestId('trigger-create-form')).toBeInTheDocument())
    expect(screen.getByLabelText('Time zone')).toHaveValue('Europe/Nowhere')
    fireEvent.change(screen.getByLabelText('Time zone'), { target: { value: typed } })
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(stored), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([stored]))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(screen.queryByTestId('trigger-create-form')).toBeNull())
    const putCall = fetchMock.mock.calls.find(([, opts]) => (opts as RequestInit)?.method === 'PUT')
    const body = JSON.parse((putCall![1] as RequestInit).body as string) as Record<string, unknown>
    expect(body.schedule).toEqual(want)
  })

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

describe('TriggerPanel — a trigger revoked with its owner’s access', () => {
  const revoked = {
    status: 'inactive',
    owner: 'alice',
    workflow_version: '1.0.0',
    stopped: { reason: 'owner_access_revoked', at: '2026-12-02T10:00:00Z', by: 'admin-1' },
  }

  it('says who revoked it and when, and that a person must claim it', async () => {
    routeFetch(() => [makeTrigger(revoked)])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    expect(screen.getByTestId('trigger-attention')).toHaveTextContent(
      'Stopped: Revoked with its owner’s access by admin-1 on 2026-12-02T10:00:00Z. A person must claim it to resume it.',
    )
  })

  it('offers claim and no Enable', async () => {
    routeFetch(() => [makeTrigger(revoked)])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    expect(screen.getByTestId('trigger-claim-btn')).toBeInTheDocument()
    expect(screen.queryByTestId('trigger-toggle-btn')).toBeNull()
  })

  it('still offers Enable for a trigger stopped for another reason', async () => {
    routeFetch(() => [makeTrigger({ ...revoked, stopped: { reason: 'owner_disabled', at: 't' } })])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    expect(screen.getByTestId('trigger-toggle-btn')).toHaveTextContent(/enable/i)
  })

  it('shows the revoked sentence when the controller answers 409 TRIGGER_REVOKED', async () => {
    routeFetch(
      () => [makeTrigger({ status: 'inactive' })],
      (method, url) =>
        method === 'POST' && url.endsWith('/enable')
          ? json(409, { error: { code: 'TRIGGER_REVOKED', message: 'trigger revoked' } })
          : undefined,
    )
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-toggle-btn'))
    await waitFor(() =>
      expect(screen.getByTestId('trigger-toggle-error')).toHaveTextContent(/must claim it to resume it/i),
    )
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
// without them does not fire until a person claims it. A change to the owner's
// access does not stop a trigger; a revocation of what the owner set up does.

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
  it('shows when an active schedule is due next, and nothing for one that is not due', async () => {
    const next = '2026-12-25T02:00:00Z'
    routeFetch(() => [
      makeTrigger({ id: 'due', name: 'due', type: 'schedule', status: 'active', schedule: { cron_expression: '0 2 * * *', next_execution: next } }),
      makeTrigger({ id: 'none', name: 'none', type: 'schedule', status: 'active', schedule: { cron_expression: '0 2 * * *' } }),
      makeTrigger({ id: 'off', name: 'off', type: 'schedule', status: 'inactive', schedule: { cron_expression: '0 2 * * *', next_execution: next } }),
    ])
    renderTriggerPanel()
    const rows = await screen.findAllByTestId('trigger-row')
    expect(within(rows[0]!).getByTestId('trigger-next-run')).toHaveTextContent(`Next run ${new Date(next).toLocaleString()}`)
    expect(within(rows[1]!).queryByTestId('trigger-next-run')).toBeNull()
    expect(within(rows[2]!).queryByTestId('trigger-next-run')).toBeNull()
  })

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
    const [legacy, owned, partial, stopped] = rows as [HTMLElement, HTMLElement, HTMLElement, HTMLElement]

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

  it('says what to publish for a pinned version that does not verify, and why its last fire was refused', async () => {
    const message = 'This version calls child 1.0.0, which is not published. Publish child first.'
    routeFetch(() => [
      makeTrigger({
        id: 'p',
        name: 'pinned-stale',
        owner: 'acct-7',
        workflow_version: '1.2.0',
        pinned_publication: {
          verifies: false,
          reason: 'called_not_verified',
          called: { name: 'child', version: '1.0.0' },
          publish_first: [{ name: 'child', version: '1.0.0' }, { name: 'parent' }],
          message,
        },
        last_fire: {
          at: '2026-12-04T09:00:00Z',
          outcome: 'refused',
          reason: 'version_not_verified',
          publication: { verifies: false, reason: 'called_not_verified', message },
        },
      }),
      makeTrigger({
        id: 'ok',
        name: 'pinned-fine',
        owner: 'acct-7',
        workflow_version: '1.2.0',
        pinned_publication: { verifies: true },
        last_fire: { at: '2026-12-04T09:00:00Z', outcome: 'started' },
      }),
    ])
    renderTriggerPanel()
    const [fine, stale] = (await screen.findAllByTestId('trigger-row')) as [HTMLElement, HTMLElement]
    expect(within(stale).getByTestId('trigger-pinned-publication')).toHaveTextContent(
      'Publish again after: child 1.0.0, then parent',
    )
    expect(within(stale).getByTestId('trigger-pinned-publication-message')).toHaveTextContent(message)
    expect(within(stale).getByTestId('trigger-last-fire')).toHaveTextContent(
      `refused: ${triggerReasonSentence('version_not_verified')}`,
    )
    expect(within(stale).getByTestId('trigger-last-fire-publication')).toHaveTextContent(message)
    expect(within(fine).queryByTestId('trigger-pinned-publication')).toBeNull()
    expect(within(fine).queryByTestId('trigger-pinned-publication-message')).toBeNull()
    expect(within(fine).queryByTestId('trigger-last-fire-publication')).toBeNull()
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

describe('TriggerPanel — a pinned version that is not published, under Needs attention', () => {
  it('asks the controller for any, and shows what it lists, also a trigger with no marker', async () => {
    const sent = routeFetch(() => [
      makeTrigger({
        name: 'to-publish', owner: 'a', workflow_version: '1.0.0', status: 'active',
        pinned_publication: { verifies: false, reason: 'not_published', message: 'Version 1.0.0 is not published.' },
      }),
    ])
    renderTriggerPanel()
    fireEvent.click(screen.getByTestId('trigger-filter-attention'))
    await waitFor(() => expect(sent.some((s) => s.url === '/api/v1/triggers?attention=any')).toBe(true))
    const row = await screen.findByTestId('trigger-row')
    expect(within(row).getByTestId('trigger-pinned-publication')).toHaveTextContent('Not published')
    expect(within(row).queryByTestId('trigger-attention')).toBeNull()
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
      'You become the owner. A later change to your access does not stop the trigger; only a revocation of what you set up does.',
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

  it('says why a trigger with a schedule that cannot run does not run', async () => {
    const why = 'the schedule cannot run: it names a date that never comes'
    routeFetch(() => [
      makeTrigger({ owner: 'a', workflow_version: '1.0.0', status: 'error', attention: ['cannot_run'], status_reason: why }),
    ])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    expect(screen.getAllByTestId('trigger-attention').map((m) => m.textContent)).toEqual([`Does not run: ${why}`])
  })

  it('says why the schedule of an active trigger is stopped, and shows no next run', async () => {
    const why = 'error_handling stopped the schedule at 2026-12-26T02:00:00Z after 1 failed start'
    routeFetch(() => [
      makeTrigger({ owner: 'a', workflow_version: '1.0.0', status: 'active', attention: ['stopped'], status_reason: why }),
    ])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    expect(screen.getAllByTestId('trigger-attention').map((m) => m.textContent)).toEqual([`Stopped: ${why}`])
    expect(screen.queryByTestId('trigger-next-run')).toBeNull()
    expect(screen.getByTestId('trigger-toggle-btn')).toHaveTextContent('Disable')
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
      "Run Daily sync now? The trigger starts the run, authorized by its owner (acct-7), not by you.",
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

  it('says why a run did not start, with the controller\'s detail and the refused execution', async () => {
    const detail = 'step "tell" (type "notify") needs permission "workflow:notify"'
    routeFetch(() => [
      makeTrigger({
        last_fire: {
          at: '2026-12-06T09:00:00Z',
          outcome: 'failed',
          reason: 'step_not_permitted',
          runs: [
            { tenant: 'client-1', execution_id: 'exec-9', error_reason: 'step_not_permitted', error_detail: detail },
          ],
        },
      }),
    ])
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    const run = screen.getByTestId('trigger-last-fire-run')
    expect(run).toHaveTextContent(
      `client-1: ${triggerReasonSentence('step_not_permitted')} ${detail} (execution exec-9)`,
    )
  })

  it.each([
    ['wf-1', 'open it from the workflow’s Run tab in that tenant.'],
    ['script-run-script-1', 'look in Run history on the Scripts page, with that tenant chosen. An opened run shows its execution ID.'],
  ])('says where to follow a run of %s picked in the fan-out panel', async (workflow, where) => {
    routeFetch(() => [{ ...fanned(), workflow_name: workflow }], (method, url) =>
      method === 'GET' && url === '/api/v1/workflows/fanouts/fo-7'
        ? json(200, {
            fanout_id: 'fo-7',
            workflow_name: workflow,
            version: '1.0.0',
            state: 'complete',
            started_at: '2026-12-06T09:00:00Z',
            targets: [{ tenant_id: 'client-1', status: 'started', execution_id: 'exec-1' }],
          })
        : undefined,
    )
    renderTriggerPanel()
    fireEvent.click(await screen.findByTestId('trigger-open-runs'))
    fireEvent.click(await screen.findByTestId('fanout-open-run'))
    expect(screen.getByTestId('trigger-open-run-note')).toHaveTextContent(`Run exec-1 in client-1: ${where}`)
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

function panelWith(props: { tenantOptions?: typeof OPTS; rootOnly?: boolean; tenantsLoading?: boolean; tenantsError?: string; workflowName?: string }) {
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
      'A grant starts only a version that is approved for automation, and the run acts with the permission list of that version. The grant must reach every tenant the trigger runs in.',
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

describe('TriggerPanel — a version that does not opt in to automation', () => {
  it('shows what to add in the form', async () => {
    const reason = 'workflow does not request pre-approval for automation: set `preapproved_for_automation: true` on the version and save it again'
    routeFetch(() => [], (method, url) =>
      method === 'POST' && url === '/api/v1/triggers'
        ? json(400, { error: `the pinned workflow version is not approved for automation: ${reason}`, code: 'version_not_approved' })
        : undefined,
    )
    render(panelWith({}))
    await waitFor(() => expect(screen.getByTestId('trigger-empty')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-trigger-create-btn'))
    fireEvent.change(screen.getByTestId('trigger-name-input'), { target: { value: 'n' } })
    fireEvent.change(screen.getByTestId('trigger-workflow-input'), { target: { value: 'wf-1' } })
    fireEvent.change(screen.getByTestId('trigger-version-input'), { target: { value: '1.0.0' } })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    expect(await screen.findByRole('alert')).toHaveTextContent(reason)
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
      'Where this trigger runs is kept as it is. To change it, use the Triggers page (All triggers in the workflow list).',
    )
    expect(screen.queryByTestId('trigger-runs-in-select')).toBeNull()
    expect(await save(sent)).toEqual(expectedPut({ scope: { mode: 'clients' } }))
  })

  it.each([
    { mode: 'clients' },
    { mode: 'tenants', tenants: ['client-1'] },
  ])('keeps the scope $mode when the tenant list failed', async (scope) => {
    const { sent } = await openEdit(makeTrigger({ ...base, scope }), { tenantOptions: [], tenantsError: 'GET /api/v1/tenants — 500' })
    expect(screen.getByTestId('trigger-tenants-error')).toHaveTextContent('could not be listed')
    expect(screen.getByTestId('trigger-runs-in-readonly')).toHaveTextContent(scope.mode === 'clients' ? 'All client tenants' : '1 tenant: client-1')
    expect(screen.getByTestId('trigger-runs-in-readonly-help')).toHaveTextContent('it could not be read')
    expect(screen.getByTestId('trigger-runs-in-readonly-help')).not.toHaveTextContent('Triggers page')
    expect(screen.queryByTestId('trigger-tenants-missing')).toBeNull()
    expect(await save(sent)).toEqual(expectedPut({ scope }))
  })

  it('shows a clients scope as such with no tenant below, and lets it be narrowed', async () => {
    const { sent } = await openEdit(makeTrigger({ ...base, scope: { mode: 'clients' } }), { tenantOptions: [] })
    const select = screen.getByTestId('trigger-runs-in-select')
    expect(select).toHaveDisplayValue('All client tenants')
    fireEvent.change(select, { target: { value: '' } })
    expect(select).toHaveDisplayValue('This tenant')
    expect(await save(sent)).toEqual(expectedPut({}))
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
    expect(screen.getByTestId('trigger-runs-in-readonly-help')).toHaveTextContent(/^Where this trigger runs is kept as it is\.$/)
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
    // The select is enabled once the form state holds the check result, the state a save reads.
    await waitFor(() => expect(select).not.toBeDisabled())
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

// A trigger an earlier release stored with a set-up grant. The set-up grant is removed: a trigger
// decides who may start which workflow version where; what a run may do comes from that
// version's permission list.
const oldGrantTrigger = {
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

describe('TriggerPanel — no set-up grant', () => {
  it('shows no set-up grant field or marker and never sends setup_grant on an edit', async () => {
    await openEditOf(oldGrantTrigger)
    expect(screen.queryByText(/set-up grant/i)).toBeNull()
    expect(screen.queryByTestId('trigger-setup-grant-input')).toBeNull()
    fetchMock.mockResolvedValueOnce(jsonResponse(oldGrantTrigger))
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([oldGrantTrigger]))
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(screen.queryByTestId('trigger-create-form')).toBeNull())
    expect('setup_grant' in sentBody('PUT')).toBe(false)
  })

  it('claims without setup_grant', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([oldGrantTrigger]))
    renderTriggerPanel()
    await waitFor(() => expect(screen.getByTestId('trigger-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('trigger-claim-btn'))
    expect(screen.queryByTestId('claim-setup-grant-input')).toBeNull()
    fetchMock.mockResolvedValueOnce(jsonResponse(oldGrantTrigger))
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))
    await waitFor(() => expect(screen.queryByTestId('claim-confirm-btn')).toBeNull())
    const body = sentBody('POST')
    expect(body.workflow_version).toBe('1.0.0')
    expect('setup_grant' in body).toBe(false)
  })

  it('says in words that a run now by another person needs workflow:execute where the trigger runs', async () => {
    const sent = routeFetch(() => [makeTrigger({ owner: 'a', workflow_version: '1.0.0' })], (method, url) =>
      method === 'POST' && url === '/api/v1/triggers/trig-1/execute'
        ? json(403, { error: 'refused', code: 'run_now_not_permitted' })
        : undefined,
    )
    renderTriggerPanel()
    await screen.findAllByTestId('trigger-row')
    fireEvent.click(screen.getByTestId('trigger-run-btn'))
    fireEvent.click(screen.getByTestId('trigger-run-confirm-btn'))
    expect(await screen.findByTestId('trigger-run-error')).toHaveTextContent(triggerReasonSentence('run_now_not_permitted'))
    expect(triggerReasonSentence('run_now_not_permitted')).toMatch(/workflow:execute/)
    expect(posts(sent, '/api/v1/triggers/trig-1/execute')).toHaveLength(1)
  })
})

// ── Every action can be reached in a narrow window (Issue #6490) ─────────────

describe('TriggerPanel — a table wider than the panel', () => {
  const why = 'version 1.0.0 of workflow wf-1 was not found, so no run starts; set the trigger to a version that exists, or delete the trigger'

  // jsdom does no layout: this reads the rules that let the table scroll and its sentences wrap.
  async function rule(selector: string): Promise<string> {
    const fs = await vi.importActual<{ readFileSync(path: string, enc: 'utf8'): string }>('node:fs')
    const css = fs.readFileSync('src/workflow/Workflow.css', 'utf8').replace(/\/\*[\s\S]*?\*\//g, '')
    // The last two parts of a block are its selector and its rules, also inside @media.
    const blocks = css.split('}').map((b) => b.split('{').slice(-2))
    return blocks.filter(([selectors]) => selectors!.split(',').some((s) => s.trim() === selector)).map(([, rules]) => rules).join(';')
  }

  it('keeps the name in view while the table scrolls, and cuts a long one that its title holds', async () => {
    const long = 'nightly-'.repeat(20)
    routeFetch(() => [makeTrigger({ name: long, owner: 'a', workflow_version: '1.0.0', status: 'active' })])
    renderTriggerPanel()
    const row = await screen.findByTestId('trigger-row')
    const name = within(row).getByText(long)
    expect(name).toHaveAttribute('title', long)
    expect(name.closest('td')).toBe(row.querySelector('td'))
    expect(name.closest('td')).toHaveClass('wf-col-name')
    expect(within(screen.getByTestId('trigger-table')).getByText('Name')).toHaveClass('wf-col-name')

    const column = await rule('.tbl .wf-col-name')
    expect(column).toMatch(/position:\s*sticky/)
    expect(column).toMatch(/left:\s*0/)
    expect(column).toMatch(/background:\s*var\(--bg-sunk\)/)
    const text = await rule('.tbl .wf-col-name .nm')
    expect(text).toMatch(/display:\s*block/)
    expect(text).toMatch(/max-width:/)
    expect(text).toMatch(/overflow:\s*hidden/)
    expect(text).toMatch(/text-overflow:\s*ellipsis/)

    // A control that gets the focus is scrolled to a place right of the column, so the padding
    // holds the widest name and the cell padding on both sides of it, in a narrow and a wide scroll box.
    const limits = (rules: string, pattern: RegExp) => (rules.match(pattern) ?? []).slice(1).map(Number)
    const [paddingPx, paddingPercent] = limits(await rule('.wf-table-scroll'), /scroll-padding-left:\s*min\((\d+)px,\s*(\d+)%\)/)
    const [namePx, nameCqi] = limits(text, /max-width:\s*min\((\d+)px,\s*(\d+)cqi\)/)
    const [cellPx] = limits(await rule('.tbl td'), /padding:\s*\d+px\s+(\d+)px;/)
    // Each width is the smaller of a fixed one and a share of the box. Between two boxes where one
    // of them changes over, both are straight lines, so these boxes stand for every box from 300px.
    const boxes = [300, (paddingPx! * 100) / paddingPercent!, (namePx! * 100) / nameCqi!, Infinity]
    for (const box of boxes.filter((b) => b >= 300)) {
      const padding = Math.min(paddingPx!, (box * paddingPercent!) / 100)
      const columnWidth = Math.min(namePx!, (box * nameCqi!) / 100) + 2 * cellPx!
      expect(padding, `scroll box of ${box}px`).toBeGreaterThanOrEqual(columnWidth)
    }
  })

  it('scrolls the table sideways, not the controls above it, and wraps the reason of a mark', async () => {
    routeFetch(() => [
      makeTrigger({
        name: 'n'.repeat(120), owner: 'a', workflow_version: '1.0.0', status: 'active',
        attention: ['cannot_run'], status_reason: why,
      }),
    ])
    renderTriggerPanel()
    const table = await screen.findByTestId('trigger-table')
    const box = table.parentElement!
    expect(box).toHaveClass('wf-table-scroll')
    for (const id of ['trigger-edit-btn', 'trigger-run-btn', 'trigger-claim-btn', 'trigger-toggle-btn', 'trigger-delete-btn']) {
      expect(box).toContainElement(screen.getByTestId(id))
    }
    expect(box).not.toContainElement(screen.getByTestId('trigger-filter-attention'))
    expect(box).not.toContainElement(screen.getByTestId('toggle-trigger-create-btn'))
    const mark = screen.getByTestId('trigger-attention')
    expect(mark).toHaveTextContent(`Does not run: ${why}`)
    expect(mark.closest('td')).toHaveClass('wf-trigger-status')

    expect(await rule('.wf-table-scroll')).toMatch(/overflow-x:\s*auto/)
    for (const cell of ['.tbl td.wf-trigger-status', '.tbl td.wf-trigger-fire']) {
      expect(await rule(cell)).toMatch(/white-space:\s*normal/)
      expect(await rule(cell)).toMatch(/min-width:\s*\d+px/)
    }
    expect(await rule('.wf-trigger-attention .pill')).toMatch(/white-space:\s*normal/)
  })

  it('shows the reason once when a stopped schedule also finds no version to run', async () => {
    const both = `error_handling stopped the schedule at 2026-12-01T02:00:00Z after 1 failed start. Also, ${why}`
    routeFetch(() => [
      makeTrigger({ owner: 'a', workflow_version: '1.0.0', status: 'active', attention: ['stopped', 'cannot_run'], status_reason: both }),
    ])
    renderTriggerPanel()
    await screen.findByTestId('trigger-table')
    expect(screen.getAllByTestId('trigger-attention').map((m) => m.textContent)).toEqual(['Stopped', `Does not run: ${both}`])
  })
})
