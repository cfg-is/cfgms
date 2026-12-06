// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * WorkflowExecutionView — run in a chosen tenant, origin on every call, and the
 * run record (Issue #6490). The browser's fetch boundary is stubbed and routed
 * by method and URL; each call answers with a new Response.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import WorkflowExecutionView from './WorkflowExecutionView.tsx'
import { withSessionProbe } from '../test/sessionProbe.ts'

const fetchMock = vi.fn<typeof fetch>()
let calls: string[] = []
let answers: Array<{ match: RegExp; answer: () => Response }> = []

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function urlOf(input: Parameters<typeof fetch>[0]): string {
  return typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
}

function on(match: RegExp, answer: () => Response) {
  answers = [{ match, answer }, ...answers]
}

beforeEach(() => {
  calls = []
  answers = []
  fetchMock.mockReset()
  fetchMock.mockImplementation((input, init) => {
    const line = `${(init?.method ?? 'GET').toUpperCase()} ${urlOf(input)}`
    calls.push(line)
    for (const a of answers) if (a.match.test(line)) return Promise.resolve(a.answer())
    return Promise.resolve(json(404, {}))
  })
  vi.stubGlobal('fetch', withSessionProbe(fetchMock))
})

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
})

const OPTIONS = [
  { id: 'client-1', label: 'Client One', parentId: 'msp-a' },
  { id: 'client 2/x', label: 'Client Two', parentId: 'msp-a' },
]

function renderView(props: Partial<React.ComponentProps<typeof WorkflowExecutionView>> = {}) {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <WorkflowExecutionView workflowName="patch fleet" {...props} />
      </AuthProvider>
    </MemoryRouter>,
  )
}

function execution(id: string, extra: Record<string, unknown> = {}) {
  return { id, workflow_name: 'patch fleet', status: 'completed', start_time: '2026-12-05T12:00:00Z', ...extra }
}

describe('Run in select', () => {
  it('is absent when the caller has no tenant below it', async () => {
    on(/GET .*\/executions/, () => json(200, { executions: [] }))
    renderView()
    await screen.findByTestId('exec-empty')
    expect(screen.queryByRole('combobox', { name: /run in/i })).not.toBeInTheDocument()
    expect(calls.every((c) => !c.includes('tenant='))).toBe(true)
  })

  it('is present with descendants, defaults to the own tenant and lists the tenants below', async () => {
    on(/GET .*\/executions/, () => json(200, { executions: [] }))
    renderView({ tenantOptions: OPTIONS, ownTenantLabel: 'MSP A (your tenant)' })
    const select = await screen.findByRole('combobox', { name: /run in/i })
    expect(select).toHaveValue('')
    const labels = within(select).getAllByRole('option').map((o) => o.textContent)
    expect(labels).toEqual(['MSP A (your tenant)', 'Client One', 'Client Two'])
  })

  it('refetches the history of the chosen tenant, URL-encoded, and goes back to the own tenant', async () => {
    on(/GET .*\/executions\?tenant=client-1$/, () => json(200, { executions: [execution('exec-client-1')] }))
    on(/GET .*\/executions$/, () => json(200, { executions: [execution('exec-own')] }))
    renderView({ tenantOptions: OPTIONS })
    expect(await screen.findByText('exec-own')).toBeInTheDocument()

    fireEvent.change(screen.getByRole('combobox', { name: /run in/i }), { target: { value: 'tenant:client-1' } })
    expect(await screen.findByText('exec-client-1')).toBeInTheDocument()
    expect(screen.queryByText('exec-own')).not.toBeInTheDocument()
    expect(calls).toContain('GET /api/v1/workflows/patch%20fleet/executions?tenant=client-1')

    fireEvent.change(screen.getByRole('combobox', { name: /run in/i }), { target: { value: 'tenant:client 2/x' } })
    await waitFor(() =>
      expect(calls).toContain('GET /api/v1/workflows/patch%20fleet/executions?tenant=client%202%2Fx'),
    )
  })

  it('executes in the chosen tenant with origin, then polls and cancels in that tenant', async () => {
    on(/GET .*\/executions$|GET .*\/executions\?/, () => json(200, { executions: [] }))
    on(/POST .*\/execute/, () => json(202, { execution_id: 'e-9', tenant_id: 'client-1' }))
    on(/GET .*\/executions\/e-9/, () => json(200, execution('e-9', { status: 'running', tenant_id: 'client-1' })))
    on(/POST .*\/cancel/, () => json(200, { cancelled: 'e-9' }))
    renderView({ origin: 'msp-a', tenantOptions: OPTIONS })
    await screen.findByTestId('exec-empty')

    fireEvent.change(screen.getByRole('combobox', { name: /run in/i }), { target: { value: 'tenant:client-1' } })
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))

    await screen.findByTestId('exec-status')
    expect(calls).toContain('POST /api/v1/workflows/patch%20fleet/execute?tenant=client-1&origin=msp-a')
    expect(calls).toContain('GET /api/v1/workflows/patch%20fleet/executions/e-9?tenant=client-1&origin=msp-a')

    // The select moving elsewhere does not move the followed run.
    fireEvent.change(screen.getByRole('combobox', { name: /run in/i }), { target: { value: '' } })
    fireEvent.click(screen.getByTestId('cancel-active-btn'))
    fireEvent.click(screen.getByTestId('cancel-confirm-btn'))
    await waitFor(() =>
      expect(calls).toContain('POST /api/v1/workflows/patch%20fleet/executions/e-9/cancel?tenant=client-1&origin=msp-a'),
    )
  })

  it('cancels a history row in the tenant the history shows', async () => {
    on(/GET .*\/executions\?tenant=client-1/, () => json(200, { executions: [execution('e-7', { status: 'running' })] }))
    on(/GET .*\/executions$/, () => json(200, { executions: [] }))
    on(/POST .*\/cancel/, () => json(200, { cancelled: 'e-7' }))
    renderView({ tenantOptions: OPTIONS })
    await screen.findByTestId('exec-empty')
    fireEvent.change(screen.getByRole('combobox', { name: /run in/i }), { target: { value: 'tenant:client-1' } })
    fireEvent.click(await screen.findByTestId('cancel-exec-btn'))
    fireEvent.click(screen.getByTestId('cancel-confirm-btn'))
    await waitFor(() =>
      expect(calls).toContain('POST /api/v1/workflows/patch%20fleet/executions/e-7/cancel?tenant=client-1'),
    )
  })

  it('shows the sentence of an unknown-tenant answer on execute', async () => {
    on(/GET .*\/executions/, () => json(200, { executions: [] }))
    on(/POST .*\/execute/, () => json(404, { error: { code: 'TENANT_NOT_FOUND', message: 'Tenant not found' } }))
    renderView({ tenantOptions: OPTIONS })
    await screen.findByTestId('exec-empty')
    fireEvent.change(screen.getByRole('combobox', { name: /run in/i }), { target: { value: 'tenant:client-1' } })
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    expect(await screen.findByTestId('execute-error')).toHaveTextContent(/not available to you/)
  })
})

describe('origin on every call of an entry that has one', () => {
  it('sends ?origin= on history, execute, status and cancel and none for an entry without', async () => {
    on(/GET .*\/executions(\?|$)/, () => json(200, { executions: [] }))
    on(/POST .*\/execute/, () => json(202, { execution_id: 'e-1' }))
    on(/GET .*\/executions\/e-1/, () => json(200, execution('e-1', { status: 'running' })))
    on(/POST .*\/cancel/, () => json(200, {}))
    renderView({ origin: 'msp-a' })
    await screen.findByTestId('exec-empty')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    await screen.findByTestId('exec-status')
    fireEvent.click(screen.getByTestId('cancel-active-btn'))
    fireEvent.click(screen.getByTestId('cancel-confirm-btn'))
    await waitFor(() => expect(calls.some((c) => c.includes('/cancel'))).toBe(true))
    expect(calls.length).toBeGreaterThanOrEqual(4)
    for (const c of calls.filter((x) => x.includes('/api/v1/workflows/'))) expect(c).toMatch(/\?origin=msp-a$/)
  })

  it('renders the ambiguous-name answer with its holders and starts nothing', async () => {
    on(/GET .*\/executions/, () => json(200, { executions: [] }))
    on(/POST .*\/execute/, () =>
      json(409, { error: 'ambiguous', code: 'WORKFLOW_NAME_AMBIGUOUS', holders: ['client-1', 'msp-a'] }),
    )
    renderView()
    await screen.findByTestId('exec-empty')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    const err = await screen.findByTestId('execute-error')
    expect(err.textContent).toBe(
      'More than one tenant holds a workflow with this name (held by client-1, msp-a). Nothing was started. Open the entry of the tenant you mean from the workflow list.',
    )
    expect(screen.queryByTestId('exec-status')).not.toBeInTheDocument()
  })

  it.each([
    ['SHARED_VERSION_NOT_VERIFIED', 409, /could not be verified/],
    ['START_REFUSED', 403, /refused to start/],
  ])('renders %s on execute with its sentence', async (code, status, sentence) => {
    on(/GET .*\/executions/, () => json(200, { executions: [] }))
    on(/POST .*\/execute/, () => json(status, { error: 'x', code }))
    renderView({ origin: 'msp-a' })
    await screen.findByTestId('exec-empty')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    expect(await screen.findByTestId('execute-error')).toHaveTextContent(sentence)
  })

  it('renders a 503 on the history read as a sentence', async () => {
    on(/GET .*\/executions/, () => json(503, { error: { code: 'SERVICE_UNAVAILABLE', message: 'm' } }))
    renderView()
    expect(await screen.findByRole('alert')).toHaveTextContent(/could not be resolved/)
  })
})

describe('run record', () => {
  const record = {
    started_by: { kind: 'user', id: 'acct-1' },
    authority: 'session',
    version: '1.2.0',
    owner_tenant: 'msp-a',
    shared: true,
  }

  async function startRun(extra: Record<string, unknown>, props: Partial<React.ComponentProps<typeof WorkflowExecutionView>> = {}) {
    on(/GET .*\/executions(\?|$)/, () => json(200, { executions: [] }))
    on(/POST .*\/execute/, () => json(202, { execution_id: 'e-1' }))
    on(/GET .*\/executions\/e-1/, () => json(200, execution('e-1', extra)))
    renderView(props)
    await screen.findByTestId('exec-empty')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    return screen.findByTestId('run-record')
  }

  it('shows who started the run, authority, version, owner tenant, shared and the tenant it ran in', async () => {
    const block = await startRun({ tenant_id: 'client-1', run_record: record })
    expect(within(block).getByTestId('run-record-started-by')).toHaveTextContent('user acct-1')
    expect(within(block).getByTestId('run-record-authority')).toHaveTextContent('session')
    expect(within(block).getByTestId('run-record-version')).toHaveTextContent('1.2.0')
    expect(within(block).getByTestId('run-record-owner')).toHaveTextContent('msp-a')
    expect(within(block).getByTestId('run-record-shared')).toHaveTextContent('shared')
    expect(within(block).getByTestId('run-record-tenant')).toHaveTextContent('client-1')
  })

  it('leaves out the owner tenant and the shared mark when the record has none', async () => {
    const block = await startRun({
      tenant_id: 'msp-a',
      run_record: { started_by: { kind: 'api_key', id: 'k-1' }, authority: 'scoped_key', version: '2.0.0' },
    })
    expect(within(block).getByTestId('run-record-started-by')).toHaveTextContent('api_key k-1')
    expect(within(block).queryByTestId('run-record-owner')).not.toBeInTheDocument()
    expect(within(block).queryByTestId('run-record-shared')).not.toBeInTheDocument()
  })

  it('names the tenant the run was started in when the execution carries none', async () => {
    const block = await startRun({}, { ownTenantId: 'msp-a' })
    expect(within(block).getByTestId('run-record-tenant')).toHaveTextContent('msp-a')
    expect(within(block).queryByTestId('run-record-started-by')).not.toBeInTheDocument()
  })

  it('history rows show who started each run', async () => {
    on(/GET .*\/executions/, () => json(200, { executions: [execution('e-1', { run_record: record }), execution('e-2')] }))
    renderView()
    const cells = await screen.findAllByTestId('exec-started-by')
    expect(cells[0]).toHaveTextContent('user acct-1')
    expect(cells[1]).toHaveTextContent('—')
  })
})

describe('a call for another tenant always names the holder (the own tenant of the caller when the entry names none)', () => {
  const PATH = '/api/v1/workflows/patch%20fleet'

  it('sends tenant and origin=<own tenant> on execute, history, status and cancel of the active run', async () => {
    on(/GET .*\/executions(\?|$)/, () => json(200, { executions: [] }))
    on(/POST .*\/execute/, () => json(202, { execution_id: 'e-9' }))
    on(/GET .*\/executions\/e-9/, () => json(200, execution('e-9', { status: 'running' })))
    on(/POST .*\/cancel/, () => json(200, {}))
    renderView({ ownTenantId: 'msp-a', tenantOptions: OPTIONS })
    await screen.findByTestId('exec-empty')
    // Own tenant: no tenant, no origin.
    expect(calls).toContain(`GET ${PATH}/executions`)

    fireEvent.change(screen.getByRole('combobox', { name: /run in/i }), { target: { value: 'tenant:client-1' } })
    await waitFor(() => expect(calls).toContain(`GET ${PATH}/executions?tenant=client-1&origin=msp-a`))
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    await screen.findByTestId('exec-status')
    expect(calls).toContain(`POST ${PATH}/execute?tenant=client-1&origin=msp-a`)
    expect(calls).toContain(`GET ${PATH}/executions/e-9?tenant=client-1&origin=msp-a`)
    fireEvent.click(screen.getByTestId('cancel-active-btn'))
    fireEvent.click(screen.getByTestId('cancel-confirm-btn'))
    await waitFor(() => expect(calls).toContain(`POST ${PATH}/executions/e-9/cancel?tenant=client-1&origin=msp-a`))
    // Every request that names a tenant names the holder too.
    for (const c of calls.filter((x) => x.includes('tenant='))) expect(c).toContain('origin=msp-a')
  })

  it('a history-row cancel carries the origin', async () => {
    on(/GET .*\/executions\?tenant=client-1/, () => json(200, { executions: [execution('e-7', { status: 'running' })] }))
    on(/GET .*\/executions$/, () => json(200, { executions: [] }))
    on(/POST .*\/cancel/, () => json(200, {}))
    renderView({ ownTenantId: 'msp-a', tenantOptions: OPTIONS })
    await screen.findByTestId('exec-empty')
    fireEvent.change(screen.getByRole('combobox', { name: /run in/i }), { target: { value: 'tenant:client-1' } })
    fireEvent.click(await screen.findByTestId('cancel-exec-btn'))
    fireEvent.click(screen.getByTestId('cancel-confirm-btn'))
    await waitFor(() =>
      expect(calls).toContain(`POST ${PATH}/executions/e-7/cancel?tenant=client-1&origin=msp-a`),
    )
  })

  it('an entry that names its own origin keeps it, with or without a chosen tenant', async () => {
    on(/GET .*\/executions/, () => json(200, { executions: [] }))
    renderView({ origin: 'msp-b', ownTenantId: 'msp-a', tenantOptions: OPTIONS })
    await screen.findByTestId('exec-empty')
    expect(calls).toContain(`GET ${PATH}/executions?origin=msp-b`)
    fireEvent.change(screen.getByRole('combobox', { name: /run in/i }), { target: { value: 'tenant:client-1' } })
    await waitFor(() => expect(calls).toContain(`GET ${PATH}/executions?tenant=client-1&origin=msp-b`))
  })

  it('changing Run in while a run is followed keeps polling the run in its own tenant and shows the new tenant history', async () => {
    on(/GET .*\/executions\?tenant=client-1/, () => json(200, { executions: [] }))
    on(/GET .*\/executions\?tenant=client%202%2Fx/, () => json(200, { executions: [execution('e-other')] }))
    on(/GET .*\/executions$/, () => json(200, { executions: [] }))
    on(/POST .*\/execute/, () => json(202, { execution_id: 'e-9' }))
    on(/GET .*\/executions\/e-9/, () => json(200, execution('e-9', { status: 'running', tenant_id: 'client-1' })))
    renderView({ ownTenantId: 'msp-a', tenantOptions: OPTIONS })
    await screen.findByTestId('exec-empty')
    fireEvent.change(screen.getByRole('combobox', { name: /run in/i }), { target: { value: 'tenant:client-1' } })
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    await screen.findByTestId('exec-status')
    const before = calls.length

    fireEvent.change(screen.getByRole('combobox', { name: /run in/i }), { target: { value: 'tenant:client 2/x' } })
    expect(await screen.findByText('e-other')).toBeInTheDocument()
    // The followed run is still shown, still read in its own tenant.
    expect(screen.getByTestId('exec-status')).toHaveTextContent('e-9')
    expect(screen.getByTestId('run-record-tenant')).toHaveTextContent('client-1')
    expect(calls.slice(before).filter((c) => /executions\/e-9/.test(c))).toEqual([])
    expect(calls.filter((c) => /executions\/e-9\?/.test(c)).every((c) => c.endsWith('?tenant=client-1&origin=msp-a'))).toBe(true)
  })
})

describe('error sentences follow what was asked', () => {
  it('a 503 on cancel says the run was not cancelled', async () => {
    on(/GET .*\/executions/, () => json(200, { executions: [execution('e-7', { status: 'running' })] }))
    on(/POST .*\/cancel/, () => json(503, { error: { code: 'SERVICE_UNAVAILABLE', message: 'x' } }))
    renderView()
    fireEvent.click(await screen.findByTestId('cancel-exec-btn'))
    fireEvent.click(screen.getByTestId('cancel-confirm-btn'))
    const err = await screen.findByTestId('cancel-error')
    expect(err).toHaveTextContent('The run was not cancelled')
    expect(err).not.toHaveTextContent(/tenant could not be resolved/)
  })

  it('names the holders of an ambiguous name as "name (id)" and asserts the whole sentence', async () => {
    on(/GET .*\/executions/, () => json(200, { executions: [] }))
    on(/POST .*\/execute/, () =>
      json(409, { error: 'ambiguous', code: 'WORKFLOW_NAME_AMBIGUOUS', holders: ['client-1', 'msp-a'] }),
    )
    renderView({ tenantLabel: (id) => (id === 'client-1' ? 'Client One (client-1)' : id) })
    await screen.findByTestId('exec-empty')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    expect((await screen.findByTestId('execute-error')).textContent).toBe(
      'More than one tenant holds a workflow with this name (held by Client One (client-1), msp-a). Nothing was started. Open the entry of the tenant you mean from the workflow list.',
    )
  })
})
