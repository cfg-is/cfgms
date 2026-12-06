// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Run across tenants from the Run tab (Issue #6490): launch choices, confirm step,
 * button label, the result table with live status, the per-target run link, the
 * history list, and the approval of a followed run in a tenant below the caller.
 * Only fetch is stubbed: the real view, hooks, apiFetch and step-up modal run.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import WorkflowExecutionView from './WorkflowExecutionView.tsx'
import { withSessionProbe } from '../test/sessionProbe.ts'

const fetchMock = vi.fn<typeof fetch>()
let calls: Array<{ line: string; body: unknown; presence: string | null }> = []
let answers: Array<{ match: RegExp; answer: (presence: string | null) => Response | Promise<Response> }> = []

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}
function on(match: RegExp, answer: (presence: string | null) => Response | Promise<Response>) {
  answers = [{ match, answer }, ...answers]
}
const lines = () => calls.map((c) => c.line)

beforeEach(() => {
  calls = []
  answers = []
  fetchMock.mockReset()
  fetchMock.mockImplementation((input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    const line = `${(init?.method ?? 'GET').toUpperCase()} ${url}`
    const presence = new Headers(init?.headers).get('X-Presence-Token')
    calls.push({ line, body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined, presence })
    for (const a of answers) if (a.match.test(line)) return Promise.resolve(a.answer(presence))
    return Promise.resolve(json(404, {}))
  })
  vi.stubGlobal('fetch', withSessionProbe(fetchMock))
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  cleanup()
})

const OPTIONS = [
  { id: 'client-1', label: 'Client One (client-1)', parentId: 'msp-a' },
  { id: 'client-2', label: 'Client Two (client-2)', parentId: 'msp-a' },
  { id: 'site-1', label: 'Site (site-1)', parentId: 'client-1' },
]
const ID = 'fo_3f2a9c0d4b1e8f7a6c5d4e3f2a1b0c9d'
const label = (id: string) => (id === 'client-1' ? 'Client One (client-1)' : id)

type ViewProps = Partial<React.ComponentProps<typeof WorkflowExecutionView>>

function view(props: ViewProps) {
  return (
    <MemoryRouter>
      <AuthProvider>
        <WorkflowExecutionView
          workflowName="patch fleet"
          ownTenantId="msp-a"
          tenantOptions={OPTIONS}
          fanoutAllowed
          tenantLabel={label}
          {...props}
        />
      </AuthProvider>
    </MemoryRouter>
  )
}

/* Renders the view; `update` re-renders the same tree with other props (a reloaded tenant list). */
function renderView(props: ViewProps = {}) {
  const r = render(view(props))
  return { ...r, update: (next: ViewProps) => r.rerender(view(next)) }
}

/* A promise the test settles itself: the answer of a request still in flight. */
function deferred(): { promise: Promise<Response>; resolve: (r: Response) => void } {
  let resolve!: (r: Response) => void
  const promise = new Promise<Response>((r) => (resolve = r))
  return { promise, resolve }
}

const tick = (ms: number) =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(ms)
  })

function started(over: Record<string, unknown> = {}) {
  return {
    fanout_id: ID,
    workflow_name: 'patch fleet',
    version: '1.2.0',
    origin_tenant: 'msp-a',
    started_at: '2026-12-06T12:00:00Z',
    targets: [
      { tenant_id: 'client-1', status: 'started', execution_id: 'e-1' },
      { tenant_id: 'client-2', status: 'refused', execution_id: 'e-2', reason: 'start_refused' },
      { tenant_id: 'site-1', status: 'refused', reason: 'target_unavailable' },
    ],
    ...over,
  }
}

function record(targets: unknown[], over: Record<string, unknown> = {}) {
  return { ...started(), started_by: { kind: 'user', id: 'acct-1' }, state: 'complete', targets, ...over }
}

function standardAnswers() {
  on(/GET .*\/executions(\?|$)/, () => json(200, { executions: [] }))
  on(/GET \/api\/v1\/workflows\/fanouts$/, () => json(200, { fanouts: [], count: 0 }))
}

async function choose(value: string) {
  fireEvent.change(await screen.findByRole('combobox', { name: /run in/i }), { target: { value } })
}

describe('launch choices', () => {
  it('offers All client tenants and Chosen tenants… for an own workflow with tenants below', async () => {
    standardAnswers()
    renderView()
    const select = await screen.findByRole('combobox', { name: /run in/i })
    expect(within(select).getByRole('option', { name: 'All client tenants' })).toBeInTheDocument()
    expect(within(select).getByRole('option', { name: 'Chosen tenants…' })).toBeInTheDocument()
  })

  it('offers neither without fanoutAllowed, and no select at all without tenants below', async () => {
    standardAnswers()
    renderView({ fanoutAllowed: false })
    const select = await screen.findByRole('combobox', { name: /run in/i })
    expect(within(select).queryByRole('option', { name: 'All client tenants' })).toBeNull()
    cleanup()
    renderView({ tenantOptions: [] })
    await screen.findByTestId('execute-btn')
    expect(screen.queryByRole('combobox', { name: /run in/i })).toBeNull()
    expect(lines().filter((l) => l.includes('/fanouts'))).toEqual([])
  })

  it('all client tenants: the button says how many tenants, the confirm step names them, the POST sends exactly those tenants', async () => {
    standardAnswers()
    on(/POST .*\/fanout$/, () => json(202, started()))
    on(/GET .*\/fanouts\/fo_/, () => json(200, record([{ tenant_id: 'client-1', status: 'started', execution_id: 'e-1', execution: { status: 'running', start_time: 's' } }])))
    renderView()
    await choose('mode:all')
    // Direct children of the caller's tenant only: client-1 and client-2, not site-1.
    expect(screen.getByTestId('execute-btn')).toHaveTextContent('Run in 2 tenants')
    fireEvent.click(screen.getByTestId('execute-btn'))
    expect(screen.getByTestId('fanout-confirm')).toHaveTextContent(
      'It runs in 2 tenants (all client tenants): Client One (client-1), client-2.',
    )
    expect(screen.getByTestId('fanout-confirm')).toHaveTextContent(
      'One run starts in each tenant. This cannot be undone by retrying: sending it again starts the runs again.',
    )
    expect(lines().some((l) => l.startsWith('POST'))).toBe(false)
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    await screen.findByTestId('fanout-panel')
    const post = calls.find((c) => c.line.startsWith('POST'))
    expect(post?.line).toBe('POST /api/v1/workflows/patch%20fleet/fanout')
    // What the confirm step named, never { all_clients: true } for the server to resolve itself.
    expect(post?.body).toEqual({ tenants: ['client-1', 'client-2'] })
  })

  it('all client tenants is disabled when no direct client tenant is listed', async () => {
    standardAnswers()
    renderView({ tenantOptions: [{ id: 'site-1', label: 'Site (site-1)', parentId: 'client-1' }] })
    const select = await screen.findByRole('combobox', { name: /run in/i })
    expect(within(select).getByRole('option', { name: 'All client tenants' })).toBeDisabled()
    expect(within(select).getByRole('option', { name: 'Chosen tenants…' })).not.toBeDisabled()
  })

  it('chosen tenants: a checklist, a count in the label (disabled at none), and the POST sends tenants', async () => {
    standardAnswers()
    on(/POST .*\/fanout$/, () => json(202, started()))
    on(/GET .*\/fanouts\/fo_/, () => json(200, record([])))
    renderView()
    await choose('mode:chosen')
    expect(screen.getByTestId('execute-btn')).toBeDisabled()
    expect(screen.getByTestId('execute-btn')).toHaveTextContent('Run in 0 tenants')
    fireEvent.click(screen.getByRole('checkbox', { name: /Site \(site-1\)/ }))
    expect(screen.getByTestId('execute-btn')).toHaveTextContent('Run in 1 tenant')
    fireEvent.click(screen.getByRole('checkbox', { name: /Client Two/ }))
    expect(screen.getByTestId('execute-btn')).toHaveTextContent('Run in 2 tenants')
    fireEvent.click(screen.getByTestId('execute-btn'))
    expect(screen.getByTestId('fanout-confirm')).toHaveTextContent('site-1, client-2')
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    await screen.findByTestId('fanout-panel')
    expect(calls.find((c) => c.line.startsWith('POST'))?.body).toEqual({ tenants: ['site-1', 'client-2'] })
  })

  it('a single-tenant choice still starts one run and keeps the Execute label', async () => {
    standardAnswers()
    renderView()
    await choose('client-1')
    expect(screen.getByTestId('execute-btn')).toHaveTextContent('Execute')
  })

  it.each([
    [409, { error: 'x', code: 'FANOUT_IN_PROGRESS' }, /still starting/],
    [409, { error: 'x', code: 'FANOUT_UNAVAILABLE' }, /not available from the root tenant/],
    [404, { error: { code: 'TENANT_NOT_FOUND', message: 'm' } }, /^One of the tenants is not available to you any more, so nothing was started\. Reload and try again\.$/],
    [413, { error: 'request body too large' }, /^The inputs and variables are too large \(over 256 KiB\)\. Nothing was started\.$/],
    [400, { error: 'x', code: 'INVALID_FANOUT_TARGETS' }, /^The controller did not accept this list of tenants: it needs at least one and at most 200\. Nothing was started\.$/],
  ])('shows the sentence of a %i refusal and no panel', async (status, body, sentence) => {
    standardAnswers()
    on(/POST .*\/fanout$/, () => json(status, body))
    renderView()
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveAttribute('data-testid', 'execute-error')
    expect(alert.textContent).toMatch(sentence)
    expect(alert).not.toHaveTextContent(/chosen/)
    expect(screen.queryByTestId('fanout-panel')).toBeNull()
  })

  it('a lost response says the runs may have started and refreshes the list', async () => {
    standardAnswers()
    on(/POST .*\/fanout$/, () => {
      throw new TypeError('Failed to fetch')
    })
    renderView()
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    const err = await screen.findByTestId('execute-error')
    expect(err).toHaveTextContent('runs may have started')
    expect(err).toHaveTextContent('Runs across tenants')
  })
})

describe('result table', () => {
  // `live` null: the first poll is still in flight, so only the 202 answer is on screen.
  async function launch(live: unknown[] | null) {
    standardAnswers()
    on(/POST .*\/fanout$/, () => json(202, started()))
    on(/GET .*\/fanouts\/fo_/, () => (live === null ? deferred().promise : json(200, record(live))))
    renderView()
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    await screen.findByTestId('fanout-panel')
  }

  it('shows started, refused with each reason in words, the summary and the 202 answer at once', async () => {
    await launch(null)
    const rows = screen.getAllByTestId('fanout-row')
    expect(rows).toHaveLength(3)
    expect(within(rows[0]!).getByText('Client One (client-1)')).toBeInTheDocument()
    expect(within(rows[0]!).getByTestId('fanout-outcome')).toHaveTextContent('started')
    expect(within(rows[1]!).getByTestId('fanout-outcome')).toHaveTextContent('refused: the controller refused to start the run')
    expect(within(rows[2]!).getByTestId('fanout-outcome')).toHaveTextContent('refused: the tenant was no longer available')
    expect(screen.getByTestId('fanout-summary')).toHaveTextContent('1 started, 2 refused')
  })

  it.each([
    ['running', 'running'],
    ['completed', 'completed'],
    ['failed', 'failed'],
    ['cancelled', 'cancelled'],
    ['awaiting_approval', 'awaiting approval'],
  ])('shows the live status %s as "%s", with end time and error', async (status, words) => {
    await launch([
      { tenant_id: 'client-1', status: 'started', execution_id: 'e-1', execution: { status, start_time: 's', end_time: '2026-12-06T12:03:10Z', error: 'approval rejected' } },
    ])
    await waitFor(() => expect(screen.getAllByTestId('fanout-run-status')[0]).toHaveTextContent(words))
    const row = screen.getAllByTestId('fanout-row')[0]!
    expect(row).toHaveTextContent('2026-12-06T12:03:10Z')
    expect(row).toHaveTextContent('approval rejected')
  })

  it('shows a pending target in words', async () => {
    await launch([{ tenant_id: 'client-1', status: 'pending' }])
    await waitFor(() => expect(screen.getByTestId('fanout-outcome')).toHaveTextContent('pending (not attempted yet)'))
  })

  it('opens a started run with ?tenant= and ?origin=<own tenant> from its link, and only started targets have one', async () => {
    on(/GET .*\/executions\/e-1/, () => json(200, { id: 'e-1', workflow_name: 'patch fleet', status: 'running', start_time: 's', tenant_id: 'client-1' }))
    await launch([{ tenant_id: 'client-1', status: 'started', execution_id: 'e-1', execution: { status: 'running', start_time: 's' } }])
    await waitFor(() => expect(screen.getAllByTestId('fanout-open-run')).toHaveLength(1))
    fireEvent.click(screen.getByTestId('fanout-open-run'))
    await screen.findByTestId('exec-status')
    expect(lines()).toContain('GET /api/v1/workflows/patch%20fleet/executions/e-1?tenant=client-1&origin=msp-a')
    expect(screen.getByTestId('run-record-tenant')).toHaveTextContent('client-1')
  })
})

describe('history of runs across tenants', () => {
  it('lists this workflow\'s fan-outs only and opens one in the same view', async () => {
    on(/GET .*\/executions(\?|$)/, () => json(200, { executions: [] }))
    on(/GET \/api\/v1\/workflows\/fanouts$/, () =>
      json(200, {
        fanouts: [record([{ tenant_id: 'client-1', status: 'started', execution_id: 'e-1' }]), record([], { fanout_id: 'fo_other', workflow_name: 'other' })],
        count: 2,
      }),
    )
    on(/GET .*\/fanouts\/fo_3f/, () => json(200, record([{ tenant_id: 'client-1', status: 'started', execution_id: 'e-1', execution: { status: 'completed', start_time: 's' } }])))
    renderView()
    const rows = await screen.findAllByTestId('fanout-history-row')
    expect(rows).toHaveLength(1)
    expect(rows[0]).toHaveTextContent('fo_3f2a9c0d4…')
    expect(rows[0]).toHaveTextContent('Complete')
    expect(rows[0]).toHaveTextContent('1')
    fireEvent.click(within(rows[0]!).getByRole('button'))
    expect(await screen.findByTestId('fanout-panel')).toBeInTheDocument()
    await waitFor(() => expect(lines()).toContain(`GET /api/v1/workflows/fanouts/${ID}`))
  })
})

describe('approval of a followed run in a tenant below the caller', () => {
  const approval = {
    approval_id: 'ap-1',
    workflow_name: 'patch fleet',
    execution_id: 'e-1',
    step_name: 'gate',
    message: 'ok to continue?',
    requested_by: 'acct-1',
    status: 'pending',
  }

  async function follow() {
    standardAnswers()
    on(/POST .*\/fanout$/, () => json(202, started()))
    on(/GET .*\/fanouts\/fo_/, () => json(200, record([{ tenant_id: 'client-1', status: 'started', execution_id: 'e-1', execution: { status: 'awaiting_approval', start_time: 's' } }])))
    on(/GET .*\/executions\/e-1/, () => json(200, { id: 'e-1', workflow_name: 'patch fleet', status: 'awaiting_approval', start_time: 's', tenant_id: 'client-1' }))
    on(/GET .*\/workflows\/approvals/, () => json(200, { approvals: [approval, { ...approval, approval_id: 'ap-x', execution_id: 'other' }], total: 2 }))
    renderView()
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    fireEvent.click(await screen.findByTestId('fanout-open-run'))
  }

  it('lists the run\'s approval with ?tenant= and decides it with ?tenant=', async () => {
    on(/POST .*\/approvals\/ap-1\/decision/, () => json(200, { resumed: true }))
    await follow()
    const table = await screen.findByTestId('run-approval')
    expect(within(table).getAllByTestId('approval-row')).toHaveLength(1)
    expect(lines()).toContain('GET /api/v1/workflows/approvals?tenant=client-1')
    fireEvent.change(within(table).getByTestId('approval-justification'), { target: { value: 'checked' } })
    fireEvent.click(within(table).getByTestId('approval-approve-btn'))
    await waitFor(() => expect(lines()).toContain('POST /api/v1/workflows/approvals/ap-1/decision?tenant=client-1'))
    expect(calls.find((c) => c.line.includes('/decision'))?.body).toEqual({ decision: 'approve', justification: 'checked' })
  })

  it('shows SELF_APPROVAL as "Someone else must decide this approval."', async () => {
    on(/POST .*\/decision/, () => json(403, { error: 'the principal that started a run cannot approve it', code: 'SELF_APPROVAL' }))
    await follow()
    const table = await screen.findByTestId('run-approval')
    fireEvent.change(within(table).getByTestId('approval-justification'), { target: { value: 'x' } })
    fireEvent.click(within(table).getByTestId('approval-approve-btn'))
    expect(await within(table).findByTestId('approval-row-error')).toHaveTextContent('Someone else must decide this approval.')
  })
})

describe('the start is sent once', () => {
  it('a double click on the confirm button of a run across tenants sends exactly one POST', async () => {
    standardAnswers()
    const answer = deferred()
    on(/POST .*\/fanout$/, () => answer.promise)
    on(/GET .*\/fanouts\/fo_/, () => json(200, record([])))
    renderView()
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    const confirm = screen.getByTestId('exec-confirm-btn')
    fireEvent.click(confirm)
    fireEvent.click(confirm)
    expect(confirm).toBeDisabled()
    await act(async () => answer.resolve(json(202, started())))
    await screen.findByTestId('fanout-panel')
    expect(lines().filter((l) => l.startsWith('POST'))).toEqual(['POST /api/v1/workflows/patch%20fleet/fanout'])
  })

  it('a double click on the confirm button of a single run sends exactly one POST', async () => {
    standardAnswers()
    const answer = deferred()
    on(/POST .*\/execute/, () => answer.promise)
    on(/GET .*\/executions\/e-9/, () => json(200, { id: 'e-9', workflow_name: 'patch fleet', status: 'running', start_time: 's' }))
    renderView()
    fireEvent.click(await screen.findByTestId('execute-btn'))
    const confirm = screen.getByTestId('exec-confirm-btn')
    fireEvent.click(confirm)
    fireEvent.click(confirm)
    expect(confirm).toBeDisabled()
    await act(async () => answer.resolve(json(202, { execution_id: 'e-9' })))
    await screen.findByTestId('exec-status')
    expect(lines().filter((l) => l.startsWith('POST'))).toEqual(['POST /api/v1/workflows/patch%20fleet/execute'])
  })
})

describe('the selection follows the tenant list', () => {
  it('drops a chosen tenant that is no longer listed from the count, the confirm step and the POST', async () => {
    standardAnswers()
    on(/POST .*\/fanout$/, () => json(202, started()))
    on(/GET .*\/fanouts\/fo_/, () => json(200, record([])))
    const { update } = renderView()
    await choose('mode:chosen')
    fireEvent.click(screen.getByRole('checkbox', { name: /Site \(site-1\)/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: /Client Two/ }))
    expect(screen.getByTestId('execute-btn')).toHaveTextContent('Run in 2 tenants')
    update({ tenantOptions: OPTIONS.filter((o) => o.id !== 'site-1') })
    expect(screen.getByTestId('execute-btn')).toHaveTextContent('Run in 1 tenant')
    fireEvent.click(screen.getByTestId('execute-btn'))
    expect(screen.getByTestId('fanout-confirm')).toHaveTextContent('It runs in 1 tenant: client-2.')
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    await screen.findByTestId('fanout-panel')
    expect(calls.find((c) => c.line.startsWith('POST'))?.body).toEqual({ tenants: ['client-2'] })
  })

  it('falls back to the own tenant when the tenant chosen to run in is no longer listed', async () => {
    standardAnswers()
    on(/POST .*\/execute/, () => json(202, { execution_id: 'e-9' }))
    const { update } = renderView()
    await choose('tenant:client-2')
    await waitFor(() => expect(lines()).toContain('GET /api/v1/workflows/patch%20fleet/executions?tenant=client-2&origin=msp-a'))
    update({ tenantOptions: OPTIONS.filter((o) => o.id !== 'client-2') })
    expect(screen.getByRole('combobox', { name: /run in/i })).toHaveValue('')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    await waitFor(() => expect(lines().filter((l) => l.startsWith('POST'))).toEqual(['POST /api/v1/workflows/patch%20fleet/execute']))
  })
})

describe('history section of runs across tenants', () => {
  it('shows an empty-state line when there is none', async () => {
    standardAnswers()
    renderView()
    const section = await screen.findByTestId('fanout-history')
    expect(within(section).getByRole('heading', { name: 'Runs across tenants' })).toBeInTheDocument()
    expect(await within(section).findByTestId('fanout-history-empty')).toHaveTextContent(
      'No runs across tenants of this workflow yet.',
    )
  })

  it('shows the list error in an alert, and Refresh reloads the list', async () => {
    on(/GET .*\/executions(\?|$)/, () => json(200, { executions: [] }))
    let fail = true
    on(/GET \/api\/v1\/workflows\/fanouts$/, () =>
      fail ? json(500, {}) : json(200, { fanouts: [record([{ tenant_id: 'client-1', status: 'started', execution_id: 'e-1' }])], count: 1 }),
    )
    renderView()
    const section = await screen.findByTestId('fanout-history')
    const alert = await within(section).findByRole('alert')
    expect(alert).toHaveTextContent('The runs across tenants could not be listed')
    expect(alert).toHaveTextContent('500')
    expect(within(section).queryByTestId('fanout-history-empty')).toBeNull()
    fail = false
    const before = lines().filter((l) => l === 'GET /api/v1/workflows/fanouts').length
    fireEvent.click(within(section).getByRole('button', { name: 'Refresh' }))
    expect(await within(section).findAllByTestId('fanout-history-row')).toHaveLength(1)
    expect(lines().filter((l) => l === 'GET /api/v1/workflows/fanouts').length).toBe(before + 1)
    expect(within(section).queryByRole('alert')).toBeNull()
  })

  it('shows each state in words', async () => {
    on(/GET .*\/executions(\?|$)/, () => json(200, { executions: [] }))
    on(/GET \/api\/v1\/workflows\/fanouts$/, () =>
      json(200, { fanouts: [record([{ tenant_id: 'client-1', status: 'pending' }], { state: 'starting' })], count: 1 }),
    )
    renderView()
    const [row] = await screen.findAllByTestId('fanout-history-row')
    expect(row).toHaveTextContent('Starting')
    expect(row).not.toHaveTextContent('starting')
  })

  const listReads = () => lines().filter((l) => l === 'GET /api/v1/workflows/fanouts').length
  const follow = () => screen.getByTestId('fanout-follow')

  async function sendLost() {
    on(/POST .*\/fanout$/, () => {
      throw new TypeError('Failed to fetch')
    })
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    expect(await screen.findByTestId('execute-error')).toHaveTextContent('runs may have started')
  }

  it('after a lost response with a baseline, reloads every 5 s until an ID not listed before appears, then says it may be the run and stops', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    on(/GET .*\/executions(\?|$)/, () => json(200, { executions: [] }))
    const old = record([{ tenant_id: 'client-1', status: 'started', execution_id: 'e-0' }], {
      fanout_id: 'fo_old',
      started_at: '2026-01-01T00:00:00Z',
    })
    let appeared = false
    // The new entry's started_at is far from the browser clock: only its ID makes it new.
    const fresh = record([], { fanout_id: 'fo_new', started_at: '2001-02-03T04:05:06Z' })
    on(/GET \/api\/v1\/workflows\/fanouts$/, () =>
      json(200, { fanouts: appeared ? [fresh, old] : [old], count: appeared ? 2 : 1 }),
    )
    renderView()
    expect(await screen.findAllByTestId('fanout-history-row')).toHaveLength(1)
    await sendLost()
    expect(follow()).toHaveAttribute('role', 'status')
    expect(follow()).toHaveTextContent('Looking for the run you sent')
    await waitFor(() => expect(listReads()).toBe(2)) // the reload right after the failure
    await tick(5000)
    await waitFor(() => expect(listReads()).toBe(3))
    appeared = true
    await tick(5000)
    await waitFor(() => expect(screen.getAllByTestId('fanout-history-row')).toHaveLength(2))
    expect(follow()).toHaveTextContent(
      'The list below was read after your request. A run across tenants started around 2001-02-03T04:05:06Z may be the one you sent.',
    )
    const reads = listReads()
    for (let k = 0; k < 4; k++) await tick(5000)
    expect(listReads()).toBe(reads)
    // Kept until the next start.
    expect(follow()).toHaveTextContent('may be the one you sent')
  })

  const NO_BASELINE =
    'The list below was read after your request, so the console cannot tell which run is new. Check it before sending again.'

  it('after a lost response with no baseline (the list had failed), names no entry and no time, and stops after the first read', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    on(/GET .*\/executions(\?|$)/, () => json(200, { executions: [] }))
    let listOk = false
    // Hours old: it must not be offered as the run sent.
    const old = record([], { fanout_id: 'fo_old', started_at: '2026-12-06T08:00:00Z' })
    on(/GET \/api\/v1\/workflows\/fanouts$/, () => (listOk ? json(200, { fanouts: [old], count: 1 }) : json(500, {})))
    renderView()
    await screen.findByTestId('fanout-history-error')
    await sendLost()
    listOk = true
    await tick(5000)
    await waitFor(() => expect(screen.getAllByTestId('fanout-history-row')).toHaveLength(1))
    expect(follow()).toHaveTextContent(NO_BASELINE)
    expect(follow()).not.toHaveTextContent('2026-12-06T08:00:00Z')
    expect(follow()).not.toHaveTextContent('may be the one you sent')
    // The watch stops after that first successful read.
    const reads = listReads()
    for (let k = 0; k < 4; k++) await tick(5000)
    expect(listReads()).toBe(reads)
    expect(follow()).toHaveTextContent(NO_BASELINE)
  })

  it('a list still reloading after a successful start is no baseline: a lost answer to the next start never says "may be"', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    on(/GET .*\/executions(\?|$)/, () => json(200, { executions: [] }))
    on(/GET .*\/fanouts\/fo_/, () => json(200, record([])))
    const first = record([], { fanout_id: ID, started_at: '2026-12-06T12:00:00Z' })
    // The first read answers at once; the reload after the first start is held open.
    let held: ReturnType<typeof deferred> | null = null
    on(/GET \/api\/v1\/workflows\/fanouts$/, () => {
      if (listReads() === 1) return json(200, { fanouts: [], count: 0 })
      if (held === null) {
        held = deferred()
        return held.promise
      }
      return json(200, { fanouts: [first], count: 1 })
    })
    on(/POST .*\/fanout$/, () => json(202, started()))
    renderView()
    await screen.findByTestId('fanout-history-empty')
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    await screen.findByTestId('fanout-panel')
    await waitFor(() => expect(listReads()).toBe(2))
    // Second start while that reload is still open; its answer is lost.
    on(/POST .*\/fanout$/, () => {
      throw new TypeError('Failed to fetch')
    })
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    expect(await screen.findByTestId('execute-error')).toHaveTextContent('runs may have started')
    // The held read (started before the second start) now answers with the first run.
    await act(async () => held!.resolve(json(200, { fanouts: [first], count: 1 })))
    await tick(5000)
    await waitFor(() => expect(follow()).toHaveTextContent(NO_BASELINE))
    expect(screen.queryByText(/may be the one you sent/)).toBeNull()
    for (let k = 0; k < 3; k++) await tick(5000)
    expect(screen.queryByText(/may be the one you sent/)).toBeNull()
  })

  it('after a lost response, says nothing appeared once 5 minutes pass, and stops reloading', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    standardAnswers()
    renderView()
    await screen.findByTestId('fanout-history-empty')
    await sendLost()
    expect(follow()).toHaveTextContent('Looking for the run you sent')
    for (let k = 0; k < 61; k++) await tick(5000)
    await waitFor(() =>
      expect(follow()).toHaveTextContent(
        'No new run across tenants appeared in 5 minutes. Use Refresh to check the list before sending again.',
      ),
    )
    const reads = listReads()
    for (let k = 0; k < 4; k++) await tick(5000)
    expect(listReads()).toBe(reads)
    expect(screen.getByTestId('fanout-history-empty')).toBeInTheDocument()
  })

  it('a reload tick never cancels a list read still in flight', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    on(/GET .*\/executions(\?|$)/, () => json(200, { executions: [] }))
    let slow = false
    const fresh = record([], { fanout_id: 'fo_new', started_at: '2026-12-06T12:00:01Z' })
    on(/GET \/api\/v1\/workflows\/fanouts$/, () =>
      slow
        ? new Promise<Response>((resolve) => setTimeout(() => resolve(json(200, { fanouts: [fresh], count: 1 })), 12000))
        : json(200, { fanouts: [], count: 0 }),
    )
    renderView()
    await screen.findByTestId('fanout-history-empty')
    slow = true
    await sendLost()
    await waitFor(() => expect(listReads()).toBe(2))
    // Two 5-second ticks pass while that read is open: skipped, not stacked or cancelling.
    await tick(5000)
    await tick(5000)
    expect(listReads()).toBe(2)
    await tick(3000)
    await waitFor(() => expect(screen.getAllByTestId('fanout-history-row')).toHaveLength(1))
    expect(follow()).toHaveTextContent('may be the one you sent')
  })
})

describe('following a run across tenants', () => {
  async function launch() {
    standardAnswers()
    on(/POST .*\/fanout$/, () => json(202, started()))
    renderView()
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    return screen.findByTestId('fanout-panel')
  }

  it('announces the summary politely as a status', async () => {
    on(/GET .*\/fanouts\/fo_/, () => deferred().promise)
    const panel = await launch()
    const status = within(panel).getByRole('status')
    expect(status).toHaveAttribute('data-testid', 'fanout-summary')
    expect(status).toHaveAttribute('aria-live', 'polite')
    expect(status).toHaveTextContent('1 started, 2 refused')
  })

  it('stops polling after 5 failed polls, keeps one alert with the first error, and Retry resumes', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    on(/GET .*\/fanouts\/fo_/, () => json(500, { error: 'store unavailable' }))
    const panel = await launch()
    const alert = await within(panel).findByRole('alert')
    expect(alert).toHaveTextContent('store unavailable')
    const polls = () => lines().filter((l) => l.startsWith('GET /api/v1/workflows/fanouts/fo_')).length
    for (let k = 0; k < 8; k++) await tick(3000)
    await waitFor(() => expect(within(panel).getByRole('alert')).toHaveTextContent('Updates stopped.'))
    expect(polls()).toBe(5)
    // The same element throughout: not removed and re-added on every failed poll.
    expect(within(panel).getByRole('alert')).toBe(alert)
    for (let k = 0; k < 4; k++) await tick(3000)
    expect(polls()).toBe(5)
    on(/GET .*\/fanouts\/fo_/, () => json(200, record([])))
    fireEvent.click(within(panel).getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(polls()).toBe(6))
    await waitFor(() => expect(within(panel).queryByRole('alert')).toBeNull())
  })
})

describe('presence and session answers of the start', () => {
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

  function presenceAnswers() {
    on(/presence\/begin/, () =>
      json(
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
      ),
    )
    on(/presence\/finish/, () => json(200, envelope({ presence_token: 'tap-token-1', expires_in: 30 })))
  }

  function stepUpRequired(): Response {
    return new Response(JSON.stringify({ error: 'step_up_required', required_assurance: 'strong', presence_required: true }), {
      status: 401,
      headers: {
        'Content-Type': 'application/json',
        'WWW-Authenticate': 'CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="workflow:execute"',
      },
    })
  }

  it('a step-up 401 goes through the shared passkey step and the retry replays the same body', async () => {
    vi.stubGlobal('navigator', { credentials: { get: vi.fn().mockResolvedValue(tapCredential) } })
    standardAnswers()
    presenceAnswers()
    on(/POST .*\/fanout$/, (presence) => (presence === 'tap-token-1' ? json(202, started()) : stepUpRequired()))
    on(/GET .*\/fanouts\/fo_/, () => json(200, record([])))
    renderView()
    await choose('mode:chosen')
    fireEvent.click(screen.getByRole('checkbox', { name: /Client Two/ }))
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    fireEvent.click(await screen.findByTestId('step-up-verify-btn'))
    await screen.findByTestId('fanout-panel')
    const posts = calls.filter((c) => c.line === 'POST /api/v1/workflows/patch%20fleet/fanout')
    expect(posts).toHaveLength(2)
    expect(posts[0]!.presence).toBeNull()
    expect(posts[1]!.presence).toBe('tap-token-1')
    expect(posts[1]!.body).toEqual(posts[0]!.body)
    expect(posts[0]!.body).toEqual({ tenants: ['client-2'] })
  })

  it('a plain 401 says the session ended, not that the passkey step failed', async () => {
    standardAnswers()
    on(/POST .*\/fanout$/, () => json(401, { error: { code: 'MISSING_API_KEY', message: 'API key required' } }))
    renderView()
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    const alert = await screen.findByTestId('execute-error')
    expect(alert).toHaveTextContent('Your session ended. Sign in again, then retry. Nothing changed.')
    expect(alert).not.toHaveTextContent(/passkey/i)
    expect(screen.queryByTestId('step-up-overlay')).toBeNull()
  })
})

describe('the handler itself sends a start once', () => {
  // Both clicks reach the handler inside one act, before React re-renders the button as
  // disabled: only the in-flight guard in the handler stops the second POST.
  it('two clicks with no re-render in between send one fan-out POST', async () => {
    standardAnswers()
    const answer = deferred()
    on(/POST .*\/fanout$/, () => answer.promise)
    on(/GET .*\/fanouts\/fo_/, () => json(200, record([])))
    renderView()
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    const confirm = screen.getByTestId('exec-confirm-btn')
    act(() => {
      confirm.click()
      confirm.click()
    })
    await act(async () => answer.resolve(json(202, started())))
    await screen.findByTestId('fanout-panel')
    expect(lines().filter((l) => l.startsWith('POST'))).toHaveLength(1)
  })

  it('two clicks with no re-render in between send one single-run POST', async () => {
    standardAnswers()
    const answer = deferred()
    on(/POST .*\/execute/, () => answer.promise)
    on(/GET .*\/executions\/e-9/, () => json(200, { id: 'e-9', workflow_name: 'patch fleet', status: 'running', start_time: 's' }))
    renderView()
    fireEvent.click(await screen.findByTestId('execute-btn'))
    const confirm = screen.getByTestId('exec-confirm-btn')
    act(() => {
      confirm.click()
      confirm.click()
    })
    await act(async () => answer.resolve(json(202, { execution_id: 'e-9' })))
    await screen.findByTestId('exec-status')
    expect(lines().filter((l) => l.startsWith('POST'))).toHaveLength(1)
  })
})

describe('at most 200 tenants', () => {
  const clientsOf = (n: number) =>
    Array.from({ length: n }, (_, i) => ({ id: `c-${i}`, label: `C ${i} (c-${i})`, parentId: 'msp-a' }))

  it('200 tenants can be sent', async () => {
    standardAnswers()
    on(/POST .*\/fanout$/, () => json(202, started()))
    on(/GET .*\/fanouts\/fo_/, () => json(200, record([])))
    renderView({ tenantOptions: clientsOf(200) })
    await choose('mode:all')
    expect(screen.getByTestId('execute-btn')).toHaveTextContent('Run in 200 tenants')
    expect(screen.getByTestId('execute-btn')).not.toBeDisabled()
    expect(screen.queryByTestId('fanout-over-limit')).toBeNull()
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    await screen.findByTestId('fanout-panel')
    expect((calls.find((c) => c.line.startsWith('POST'))?.body as { tenants: string[] }).tenants).toHaveLength(200)
  })

  it('201 tenants are blocked with a status line, and nothing is sent', async () => {
    standardAnswers()
    renderView({ tenantOptions: clientsOf(201) })
    await choose('mode:all')
    expect(screen.getByTestId('execute-btn')).toBeDisabled()
    const status = screen.getByTestId('fanout-over-limit')
    expect(status).toHaveAttribute('role', 'status')
    expect(status).toHaveTextContent(
      'A run across tenants takes at most 200 tenants; 201 are selected. Use “Chosen tenants…” and send them in groups.',
    )
    fireEvent.click(screen.getByTestId('execute-btn'))
    expect(screen.queryByTestId('exec-confirm-btn')).toBeNull()
    expect(lines().some((l) => l.startsWith('POST'))).toBe(false)
  })
})

describe('a target that changes under the user', () => {
  it('a single tenant that left the list: notice in a status line until the user changes the selection', async () => {
    standardAnswers()
    const { update } = renderView()
    await choose('tenant:client-2')
    update({ tenantOptions: OPTIONS.filter((o) => o.id !== 'client-2') })
    const notice = screen.getByTestId('run-in-notice')
    expect(notice).toHaveAttribute('role', 'status')
    expect(notice).toHaveTextContent('Client Two (client-2) is no longer in your tenant list. The run is now set to your own tenant.')
    await choose('tenant:client-1')
    expect(screen.queryByTestId('run-in-notice')).toBeNull()
  })

  it('chosen tenants that left the list: notice with the count, cleared when a run starts', async () => {
    standardAnswers()
    on(/POST .*\/fanout$/, () => json(202, started()))
    on(/GET .*\/fanouts\/fo_/, () => json(200, record([])))
    const { update } = renderView()
    await choose('mode:chosen')
    fireEvent.click(screen.getByRole('checkbox', { name: /Site \(site-1\)/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: /Client One/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: /Client Two/ }))
    update({ tenantOptions: OPTIONS.filter((o) => o.id === 'client-2') })
    expect(screen.getByTestId('run-in-notice')).toHaveTextContent(
      '2 selected tenants are no longer in your tenant list and were removed from the selection.',
    )
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    await screen.findByTestId('fanout-panel')
    expect(screen.queryByTestId('run-in-notice')).toBeNull()
  })

  it('closes the open confirm step when the chosen tenants change under it; the notice says why', async () => {
    standardAnswers()
    const { update } = renderView()
    await choose('mode:chosen')
    fireEvent.click(screen.getByRole('checkbox', { name: /Site \(site-1\)/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: /Client Two/ }))
    fireEvent.click(screen.getByTestId('execute-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    update({ tenantOptions: OPTIONS.filter((o) => o.id !== 'site-1') })
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.getByTestId('run-in-notice')).toHaveTextContent('1 selected tenant is no longer in your tenant list')
    expect(lines().some((l) => l.startsWith('POST'))).toBe(false)
  })

  it('closes the open confirm step of a single run when its tenant leaves the list', async () => {
    standardAnswers()
    const { update } = renderView()
    await choose('tenant:client-2')
    fireEvent.click(screen.getByTestId('execute-btn'))
    expect(screen.getByTestId('single-confirm-where')).toHaveTextContent('This runs patch fleet in Client Two (client-2).')
    update({ tenantOptions: OPTIONS.filter((o) => o.id !== 'client-2') })
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.getByTestId('run-in-notice')).toHaveTextContent('Client Two (client-2) is no longer in your tenant list')
  })

  it('closes the open confirm step when the run falls from across tenants to a single run', async () => {
    standardAnswers()
    const { update } = renderView()
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    expect(screen.getByTestId('fanout-confirm')).toBeInTheDocument()
    update({ fanoutAllowed: false })
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.getByTestId('run-in-notice')).toHaveTextContent(
      'A run across tenants is no longer offered here. The run is now set to your own tenant.',
    )
    expect(screen.getByTestId('execute-btn')).toHaveTextContent('Execute')
  })

  it('closes the open confirm step for all client tenants when the set of clients changes', async () => {
    standardAnswers()
    const { update } = renderView()
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    update({ tenantOptions: [...OPTIONS, { id: 'client-3', label: 'Client Three (client-3)', parentId: 'msp-a' }] })
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.getByTestId('run-in-notice')).toHaveTextContent(
      'Where the run goes changed while the confirm step was open. Check it and confirm again.',
    )
    expect(screen.getByTestId('execute-btn')).toHaveTextContent('Run in 3 tenants')
  })

  it('the confirm step of a single run names where it runs, the own tenant included', async () => {
    standardAnswers()
    renderView()
    fireEvent.click(await screen.findByTestId('execute-btn'))
    expect(screen.getByTestId('single-confirm-where')).toHaveTextContent('This runs patch fleet in msp-a.')
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    await choose('tenant:client-1')
    fireEvent.click(screen.getByTestId('execute-btn'))
    expect(screen.getByTestId('single-confirm-where')).toHaveTextContent('This runs patch fleet in Client One (client-1).')
    cleanup()
    renderView({ tenantOptions: [] })
    fireEvent.click(await screen.findByTestId('execute-btn'))
    expect(screen.queryByTestId('single-confirm-where')).toBeNull()
  })

  it('a tenant that left the list does not come back ticked when it returns', async () => {
    standardAnswers()
    const { update } = renderView()
    await choose('mode:chosen')
    fireEvent.click(screen.getByRole('checkbox', { name: /Site \(site-1\)/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: /Client Two/ }))
    update({ tenantOptions: OPTIONS.filter((o) => o.id !== 'site-1') })
    update({ tenantOptions: OPTIONS })
    expect(screen.getByRole('checkbox', { name: /Site \(site-1\)/ })).not.toBeChecked()
    expect(screen.getByRole('checkbox', { name: /Client Two/ })).toBeChecked()
    expect(screen.getByTestId('execute-btn')).toHaveTextContent('Run in 1 tenant')
  })

  it('a single tenant that left and came back is not selected again', async () => {
    standardAnswers()
    const { update } = renderView()
    await choose('tenant:client-2')
    update({ tenantOptions: OPTIONS.filter((o) => o.id !== 'client-2') })
    update({ tenantOptions: OPTIONS })
    expect(screen.getByRole('combobox', { name: /run in/i })).toHaveValue('')
  })
})

describe('a poll of the run across tenants that never answers', () => {
  it('is given up after 20 s each time; after five, polling stops with Retry', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    standardAnswers()
    on(/POST .*\/fanout$/, () => json(202, started()))
    on(/GET .*\/fanouts\/fo_/, () => new Promise<Response>(() => {}))
    renderView()
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    fireEvent.click(screen.getByTestId('exec-confirm-btn'))
    const panel = await screen.findByTestId('fanout-panel')
    const polls = () => lines().filter((l) => l.startsWith('GET /api/v1/workflows/fanouts/fo_')).length
    for (let k = 0; k < 130; k++) await tick(1000)
    await waitFor(() => expect(within(panel).getByRole('alert')).toHaveTextContent('The controller did not answer within 20 seconds.'))
    expect(within(panel).getByRole('alert')).toHaveTextContent('Updates stopped.')
    expect(polls()).toBe(5)
    expect(within(panel).getByRole('button', { name: 'Retry' })).toBeInTheDocument()
  })
})

describe('the confirm step and a reordered tenant list', () => {
  it('stays open, with no notice, when the list reloads with the same tenants in another order', async () => {
    standardAnswers()
    const { update } = renderView()
    await choose('mode:all')
    fireEvent.click(screen.getByTestId('execute-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    update({ tenantOptions: [...OPTIONS].reverse() })
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(screen.getByTestId('fanout-confirm')).toHaveTextContent('It runs in 2 tenants')
    expect(screen.queryByTestId('run-in-notice')).toBeNull()
  })
})
