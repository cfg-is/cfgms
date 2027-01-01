// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Schedule and On event from the script run panel (Epic #6900).
 *
 * Key invariants tested:
 * 1. Schedule and On event appear only for a published one-step workflow.
 * 2. Create posts POST /api/v1/triggers for that workflow at its exact version, with
 *    the run panel's selector and parameter values as the stored run inputs
 *    (targets, param_<name>) and an enabled schedule or webhook.
 * 3. A refused set-up shows the controller's reason; nothing else is sent.
 * 4. The triggers of that workflow are listed; other workflows' triggers are not.
 */
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import RunPanel from './RunPanel.tsx'
import type { ScriptMetadata } from './useScripts.ts'
import { versionTriggerBody } from '../workflow/useTriggers.ts'
import { withSessionProbe, type SessionProbePrincipal } from '../test/sessionProbe.ts'

const fetchMock = vi.fn<typeof fetch>()
const WF_ID = 'script-run-script-1'

beforeEach(() => {
  vi.stubGlobal('fetch', withSessionProbe(fetchMock))
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
})

function makeScript(): ScriptMetadata {
  return {
    id: 'script-1',
    name: 'Test Script',
    description: '',
    version: { major: 1, minor: 0, patch: 0, prerelease: '', build_meta: '' },
    author: 'a',
    tags: [],
    category: 'maintenance',
    platform: ['linux'],
    shell: 'bash',
    parameters: [
      { name: 'zone', type: 'string', required: true, description: '' },
      { name: 'note', type: 'string', required: false, description: '' },
    ],
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    idempotent: true,
    timeout: 0,
    run_pick: false,
  } as ScriptMetadata
}

function envelope(data: unknown, status = 200) {
  return new Response(JSON.stringify({ data, timestamp: '2026-12-01T00:00:00Z' }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function plain(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

const listed = [
  { id: 't-1', name: 'nightly', type: 'schedule', status: 'active', workflow_name: WF_ID, workflow_version: '1.0.0',
    schedule: { cron_expression: '0 2 * * *' } },
  { id: 't-2', name: 'other', type: 'schedule', status: 'active', workflow_name: 'backup', workflow_version: '2.0.0',
    schedule: { cron_expression: '0 3 * * *' } },
]

function install(
  state = 'published',
  create: () => Response = () => plain({ id: 't-new', name: 'n' }, 201),
  tenants: Record<string, unknown>[] = [],
  /** The run-workflow state per run tenant ('' for the person's own); 'ambiguous' is a 409 with holders. */
  stateOf: (tenant: string) => string = () => state,
) {
  fetchMock.mockImplementation((input, init) => {
    const url = String(input)
    const method = init?.method ?? 'GET'
    if (url === '/api/v1/tenants') return Promise.resolve(envelope(tenants))
    if (/\/run-workflow(\?|$)/.test(url)) {
      const sp = new URL(url, 'http://x').searchParams
      const tenantState = stateOf(sp.get('tenant') ?? '')
      if (tenantState === 'ambiguous' && sp.get('origin') === null) {
        return Promise.resolve(plain({ error: 'ambiguous', code: 'WORKFLOW_NAME_AMBIGUOUS', holders: ['root', 'msp-a'] }, 409))
      }
      const answered = tenantState === 'ambiguous' ? 'published' : tenantState
      return Promise.resolve(envelope({ state: answered, workflow_id: WF_ID, workflow_version: '1.0.0', content_hash: 'h' }))
    }
    if (url === '/api/v1/triggers' && method === 'POST') return Promise.resolve(create())
    if (url === '/api/v1/triggers') return Promise.resolve(plain({ triggers: listed, count: listed.length }))
    return Promise.resolve(envelope({}))
  })
}

function posts() {
  return fetchMock.mock.calls.filter((c) => String(c[0]) === '/api/v1/triggers' && c[1]?.method === 'POST')
}

function renderPanel() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <RunPanel script={makeScript()} onClose={vi.fn()} />
      </AuthProvider>
    </MemoryRouter>,
  )
}

async function fillRun() {
  await waitFor(() => expect(screen.getByTestId('script-schedule-btn')).toBeInTheDocument())
  fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), { target: { value: ' tag:web ' } })
  fireEvent.change(screen.getByTestId('param-input-zone'), { target: { value: ' eu ' } })
}

describe('versionTriggerBody', () => {
  it('builds an enabled schedule or webhook of the exact version with the stored inputs', () => {
    expect(versionTriggerBody('n', WF_ID, '1.0.0', { targets: 'all' }, { kind: 'schedule', cron: '0 2 * * *', timezone: '' })).toEqual({
      name: 'n', type: 'schedule', workflow_name: WF_ID, workflow_version: '1.0.0', variables: { targets: 'all' },
      schedule: { cron_expression: '0 2 * * *', enabled: true },
    })
    expect(versionTriggerBody('n', WF_ID, '1.0.0', { targets: 'all' }, { kind: 'event', webhookPath: '/h' })).toEqual({
      name: 'n', type: 'webhook', workflow_name: WF_ID, workflow_version: '1.0.0', variables: { targets: 'all' },
      webhook: { path: '/h', enabled: true },
    })
  })
})

describe('RunPanel — Schedule and On event', () => {
  it('offers nothing until the script version is published', async () => {
    install('unpublished')
    renderPanel()
    await waitFor(() => expect(screen.getByTestId('run-workflow-state')).toBeInTheDocument())
    expect(screen.queryByTestId('script-schedule-btn')).not.toBeInTheDocument()
    expect(screen.queryByTestId('script-on-event-btn')).not.toBeInTheDocument()
  })

  it('creates a schedule of the published version with the run panel targets and parameters', async () => {
    install()
    renderPanel()
    await fillRun()
    fireEvent.click(screen.getByTestId('script-schedule-btn'))
    expect(screen.getByTestId('script-trigger-summary')).toHaveTextContent(`runs workflow ${WF_ID} version 1.0.0 on tag:web with zone=eu`)
    fireEvent.change(screen.getByTestId('script-trigger-name'), { target: { value: 'nightly-probe' } })
    fireEvent.change(screen.getByTestId('script-trigger-cron'), { target: { value: '0 2 * * *' } })
    fireEvent.change(screen.getByTestId('script-trigger-timezone'), { target: { value: 'Europe/Berlin' } })
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))

    await waitFor(() => expect(screen.getByTestId('script-trigger-created')).toHaveTextContent('Trigger nightly-probe created.'))
    expect(posts()).toHaveLength(1)
    expect(JSON.parse(String(posts()[0]?.[1]?.body))).toEqual({
      name: 'nightly-probe', type: 'schedule', workflow_name: WF_ID, workflow_version: '1.0.0',
      variables: { targets: 'tag:web', param_zone: 'eu' },
      schedule: { cron_expression: '0 2 * * *', timezone: 'Europe/Berlin', enabled: true },
    })
    expect(fetchMock.mock.calls.filter((c) => String(c[0]).endsWith('/execute'))).toHaveLength(0)
  })

  it('creates an event trigger on a webhook path', async () => {
    install()
    renderPanel()
    await fillRun()
    fireEvent.click(screen.getByTestId('script-on-event-btn'))
    fireEvent.change(screen.getByTestId('script-trigger-name'), { target: { value: 'on-ticket' } })
    fireEvent.change(screen.getByTestId('script-trigger-webhook-path'), { target: { value: '/hooks/on-ticket' } })
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    await waitFor(() => expect(posts()).toHaveLength(1))
    expect(JSON.parse(String(posts()[0]?.[1]?.body))).toEqual({
      name: 'on-ticket', type: 'webhook', workflow_name: WF_ID, workflow_version: '1.0.0',
      variables: { targets: 'tag:web', param_zone: 'eu' }, webhook: { path: '/hooks/on-ticket', enabled: true },
    })
  })

  it('refuses locally without a selector or a name, and sends nothing', async () => {
    install()
    renderPanel()
    await waitFor(() => expect(screen.getByTestId('script-schedule-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('script-schedule-btn'))
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    expect(screen.getByTestId('script-trigger-error')).toHaveTextContent('Enter the target selector first')
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), { target: { value: 'all' } })
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    expect(screen.getByTestId('script-trigger-error')).toHaveTextContent('Trigger name is required')
    fireEvent.click(screen.getByTestId('script-on-event-btn'))
    fireEvent.change(screen.getByTestId('script-trigger-name'), { target: { value: 'x' } })
    fireEvent.change(screen.getByTestId('script-trigger-webhook-path'), { target: { value: 'hooks' } })
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    expect(screen.getByTestId('script-trigger-error')).toHaveTextContent('Webhook path must start with /')
    expect(posts()).toHaveLength(0)
  })

  it('shows the controller reason of a refused set-up', async () => {
    install('published', () => plain({ error: 'invalid workflow inputs: param_x', code: 'inputs_invalid' }, 400))
    renderPanel()
    await fillRun()
    fireEvent.click(screen.getByTestId('script-schedule-btn'))
    fireEvent.change(screen.getByTestId('script-trigger-name'), { target: { value: 'p' } })
    fireEvent.change(screen.getByTestId('script-trigger-cron'), { target: { value: '0 2 * * *' } })
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    await waitFor(() =>
      expect(screen.getByTestId('script-trigger-error')).toHaveTextContent('The pinned version does not take these inputs.'),
    )
  })

  it('lists the triggers of the one-step workflow only', async () => {
    install()
    renderPanel()
    await waitFor(() => expect(screen.getAllByTestId('script-trigger-row')).toHaveLength(1))
    const row = screen.getByTestId('script-trigger-row')
    expect(row).toHaveTextContent('nightly')
    expect(row).toHaveTextContent('0 2 * * *')
    expect(row).toHaveTextContent('1.0.0')
    expect(screen.queryByText('other')).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Manage triggers' })).toHaveAttribute('href', '/workflows/triggers')
  })
})

// ── Where the trigger runs (Epic #6900) ───────────────────────────────────────

/** A person of an MSP tenant with two client tenants below it. */
const MSP_PRINCIPAL: SessionProbePrincipal = { username: 'tech', tenant_id: 'msp-a', root_scope: false }
const MSP_TENANTS = [
  { id: 'root', name: 'Root', parent_id: '', status: 'active' },
  { id: 'msp-a', name: 'MSP A', parent_id: 'root', status: 'active' },
  { id: 'client-1', name: 'Client One', parent_id: 'msp-a', status: 'active' },
  { id: 'client-2', name: 'Client Two', parent_id: 'msp-a', status: 'active' },
]

/** Every POST to the trigger route, with or without a query. */
function triggerPosts() {
  return fetchMock.mock.calls.filter((c) => String(c[0]).startsWith('/api/v1/triggers') && c[1]?.method === 'POST')
}

describe('RunPanel — where a schedule or event trigger runs [REQUIRED]', () => {
  function renderAsMsp() {
    vi.stubGlobal('fetch', withSessionProbe(fetchMock, MSP_PRINCIPAL))
    install('published', undefined, MSP_TENANTS)
    renderPanel()
  }

  async function openSchedule() {
    await fillRun()
    fireEvent.click(screen.getByTestId('script-schedule-btn'))
    fireEvent.change(screen.getByTestId('script-trigger-name'), { target: { value: 'nightly-probe' } })
    fireEvent.change(screen.getByTestId('script-trigger-cron'), { target: { value: '0 2 * * *' } })
    const runsIn = screen.getByTestId('script-trigger-runs-in-select')
    await waitFor(() => expect(within(runsIn).getAllByRole('option')).toHaveLength(3))
    return runsIn
  }

  async function create(): Promise<Record<string, unknown>> {
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    await waitFor(() => expect(triggerPosts()).toHaveLength(1))
    // The trigger is set up in the person's own tenant: no ?tenant=, as cfg without --tenant.
    expect(String(triggerPosts()[0]![0])).toBe('/api/v1/triggers')
    return JSON.parse(String(triggerPosts()[0]![1]!.body)) as Record<string, unknown>
  }

  it('offers this tenant, all client tenants and chosen tenants; this tenant sends no scope', async () => {
    renderAsMsp()
    const runsIn = await openSchedule()
    expect(within(runsIn).getAllByRole('option').map((o) => o.textContent)).toEqual([
      'This tenant',
      'All client tenants',
      'Chosen tenants…',
    ])
    const body = await create()
    expect(body).not.toHaveProperty('scope')
    expect(body).not.toHaveProperty('authority')
  })

  it('a chosen client tenant is sent as scope mode tenants, as cfg --tenants', async () => {
    renderAsMsp()
    const runsIn = await openSchedule()
    fireEvent.change(runsIn, { target: { value: 'mode:chosen' } })
    const client1 = screen.getAllByTestId('script-trigger-tenant-option').find((o) => (o as HTMLInputElement).value === 'client-1')!
    fireEvent.click(client1)
    const body = await create()
    expect(body.scope).toEqual({ mode: 'tenants', tenants: ['client-1'] })
    expect(body.variables).toEqual({ targets: 'tag:web', param_zone: 'eu' })
  })

  it('all client tenants is sent as scope mode clients, as cfg --scope clients', async () => {
    renderAsMsp()
    const runsIn = await openSchedule()
    fireEvent.change(runsIn, { target: { value: 'mode:all' } })
    expect(await create()).toMatchObject({ scope: { mode: 'clients' } })
  })

  it('chosen tenants with none ticked sends nothing', async () => {
    renderAsMsp()
    const runsIn = await openSchedule()
    fireEvent.change(runsIn, { target: { value: 'mode:chosen' } })
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    expect(screen.getByTestId('script-trigger-error')).toHaveTextContent('Choose at least one tenant')
    expect(triggerPosts()).toHaveLength(0)
  })

  it('opens with the tenant picked in Run in as the one tenant it runs in', async () => {
    renderAsMsp()
    fireEvent.change(await screen.findByTestId('run-tenant'), { target: { value: 'client-2' } })
    const runsIn = await openSchedule()
    expect(runsIn).toHaveValue('mode:chosen')
    const body = await create()
    expect(body.scope).toEqual({ mode: 'tenants', tenants: ['client-2'] })
  })

  it('a root-scoped person sets a trigger up in its own tenant only, with the reason', async () => {
    install()
    renderPanel()
    await fillRun()
    fireEvent.click(screen.getByTestId('script-schedule-btn'))
    await waitFor(() => expect(screen.getByTestId('script-trigger-runs-in-root')).toBeInTheDocument())
    expect(within(screen.getByTestId('script-trigger-runs-in-select')).getAllByRole('option').map((o) => o.textContent)).toEqual([
      'This tenant',
    ])
  })
})

describe('RunPanel — Schedule and On event follow the own-tenant read [REQUIRED]', () => {
  function renderAsMsp(stateOf: (tenant: string) => string) {
    vi.stubGlobal('fetch', withSessionProbe(fetchMock, MSP_PRINCIPAL))
    install('published', undefined, MSP_TENANTS, stateOf)
    renderPanel()
  }

  it('stay offered, and a half-filled form stays, when Run in picks a tenant whose read is not published', async () => {
    renderAsMsp((tenant) => (tenant === '' ? 'published' : 'unpublished'))
    await fillRun()
    fireEvent.click(screen.getByTestId('script-schedule-btn'))
    fireEvent.change(screen.getByTestId('script-trigger-name'), { target: { value: 'half-filled' } })
    fireEvent.change(await screen.findByTestId('run-tenant'), { target: { value: 'client-1' } })
    await waitFor(() => expect(screen.getByTestId('run-workflow-state')).toHaveTextContent('has not been published'))
    expect(screen.getByTestId('script-trigger-name')).toHaveValue('half-filled')
    fireEvent.change(screen.getByTestId('script-trigger-cron'), { target: { value: '0 2 * * *' } })
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    await waitFor(() => expect(triggerPosts()).toHaveLength(1))
    expect(JSON.parse(String(triggerPosts()[0]![1]!.body))).toMatchObject({ name: 'half-filled', workflow_name: WF_ID })
  })

  it('are not offered when the version is not published from your own tenant, and the panel says why', async () => {
    renderAsMsp((tenant) => (tenant === '' ? 'unpublished' : 'published'))
    fireEvent.change(await screen.findByTestId('run-tenant'), { target: { value: 'client-1' } })
    await waitFor(() => expect(screen.getByTestId('run-workflow-state')).toHaveTextContent('published — ready to run'))
    expect(screen.queryByTestId('script-schedule-btn')).not.toBeInTheDocument()
    expect(screen.getByTestId('script-trigger-unavailable')).toHaveTextContent(
      'Schedule and On event are not offered: a trigger is set up in your own tenant, where this script version has not been published or approved by a person with a tap.',
    )
  })

  it('are not offered when more than one library of your tenant holds the script, even with a library picked', async () => {
    renderAsMsp((tenant) => (tenant === '' ? 'ambiguous' : 'published'))
    fireEvent.change(await screen.findByTestId('run-origin'), { target: { value: 'msp-a' } })
    await waitFor(() => expect(screen.getByTestId('run-workflow-state')).toBeInTheDocument())
    expect(screen.queryByTestId('script-schedule-btn')).not.toBeInTheDocument()
    expect(screen.getByTestId('script-trigger-unavailable')).toHaveTextContent(
      "Schedule and On event are not offered: more than one library of your tenant's chain holds this script, and a trigger names no library.",
    )
  })
})
