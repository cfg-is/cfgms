// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * QueryView test suite (Issue #6542). Real AuthProvider, apiFetch and
 * StepUpModal; only global fetch is stubbed at the network edge.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import QueryView from './QueryView.tsx'

const fetchMock = vi.fn<typeof fetch>()
const kindsUrl = '/api/v1/query/kinds'
const queryUrl = '/api/v1/query'
const rawUrl = '/api/v1/query/raw'

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
  localStorage.clear()
  sessionStorage.clear()
})

function jsonResponse(status: number, body: unknown = {}, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } })
}

const envelope = (data: unknown) => ({ data, timestamp: '2026-12-30T14:03:06Z' })
const refused = (status: number, code: string, message: string, headers?: Record<string, string>) =>
  jsonResponse(status, { error: { code, message } }, headers)

const columns = (...names: string[]) => names.map((name) => ({ name, description: name }))
const kinds = {
  kinds: [
    { name: 'os', description: 'Operating system.', source: 'stored', columns: columns('name', 'version') },
    { name: 'uptime', description: 'Time since start.', source: 'live', columns: columns('days', 'version') },
  ],
  operators: ['equals', 'not_equals', 'contains', 'starts_with', 'greater', 'less'],
}

const askedAt = '2026-12-30T14:00:00Z'
const answer = (devices: unknown[], extra: Record<string, unknown> = {}) =>
  jsonResponse(
    200,
    envelope({ kind: 'os', source: 'stored', columns: ['version', 'name'], asked_at: askedAt, devices, ...extra }),
  )
const device = (id: string, outcome: string, extra: Record<string, unknown> = {}) => ({
  device_id: id,
  hostname: `host-${id}`,
  tenant_id: 'acme-corp',
  outcome,
  ...extra,
})
const row = { name: 'linux', version: '12' }

function serve(
  query: () => Response | Promise<Response>,
  kindsResponse: () => Response = () => jsonResponse(200, envelope(kinds)),
) {
  fetchMock.mockImplementation((url) => {
    const u = String(url)
    if (u === kindsUrl) return Promise.resolve(kindsResponse())
    if (u === queryUrl || u === rawUrl) return Promise.resolve(query())
    return Promise.resolve(jsonResponse(404))
  })
}

const queryCalls = () => fetchMock.mock.calls.filter(([u]) => String(u) === queryUrl || String(u) === rawUrl)
const urlOf = (call: number) => String(queryCalls().at(call)?.[0])
const bodyOf = (call: number): unknown => JSON.parse(String(queryCalls().at(call)?.[1]?.body))

function renderView() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <QueryView />
      </AuthProvider>
    </MemoryRouter>,
  )
}

const set = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } })
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }))
const group = (name: string) => screen.getByRole('region', { name })

async function ask(selector = 'tag:edge') {
  await screen.findByLabelText('Fact kind')
  set('Devices', selector)
  click('Ask')
}

describe('QueryView form', () => {
  it('offers the kinds with their description and source', async () => {
    serve(() => answer([]))
    renderView()
    expect(screen.getByRole('status', { name: /loading/i })).toBeInTheDocument()
    const kind = (await screen.findByLabelText('Fact kind')) as HTMLSelectElement
    expect(Array.from(kind.options).map((o) => o.value)).toEqual(['os', 'uptime'])
    expect(screen.getByText(/Operating system\. Answered from stored facts\./)).toBeInTheDocument()
    set('Fact kind', 'uptime')
    expect(screen.getByText(/Time since start\. Answered live/)).toBeInTheDocument()
    expect(screen.getByText('No question asked yet.')).toBeInTheDocument()
  })

  it('sends the kind, the filters and the selector', async () => {
    serve(() => answer([]))
    renderView()
    await screen.findByLabelText('Fact kind')
    click('Add filter')
    set('Filter 1 column', 'version')
    set('Filter 1 operator', 'starts_with')
    set('Filter 1 value', '12')
    await ask('  acme-corp/tag:edge ')
    await screen.findByText('No devices matched')
    expect(bodyOf(0)).toEqual({
      kind: 'os',
      filters: [{ column: 'version', op: 'starts_with', value: '12' }],
      selector: 'acme-corp/tag:edge',
    })
  })

  it('allows at most eight filters, removes one, and drops those of a column the new kind lacks', async () => {
    serve(() => answer([]))
    renderView()
    await screen.findByLabelText('Fact kind')
    for (let i = 0; i < 8; i++) click('Add filter')
    expect(screen.getByRole('button', { name: 'Add filter' })).toBeDisabled()
    for (let i = 8; i > 2; i--) click(`Remove filter ${i}`)
    set('Filter 2 column', 'version')
    set('Filter 2 value', 'kept')
    set('Fact kind', 'uptime')
    expect(screen.getByLabelText('Filter 1 value')).toHaveValue('kept')
    expect(screen.queryByLabelText('Filter 2 value')).toBeNull()
  })

  it('does not ask without a selector', async () => {
    serve(() => answer([]))
    renderView()
    await screen.findByLabelText('Fact kind')
    click('Ask')
    expect(screen.getByRole('alert')).toHaveTextContent('A selector is required')
    expect(queryCalls()).toHaveLength(0)
  })

  it('shows the error of the kinds with a working retry', async () => {
    let attempts = 0
    serve(
      () => answer([]),
      () => (++attempts === 1 ? refused(500, 'STORE_ERROR', 'Failed to read the roles') : jsonResponse(200, envelope(kinds))),
    )
    renderView()
    expect(await screen.findByRole('alert')).toHaveTextContent('Failed to read the roles')
    click('Try again')
    expect(await screen.findByLabelText('Fact kind')).toBeInTheDocument()
  })

  it.each([
    ['NO_QUERY_ROLE', () => refused(403, 'NO_QUERY_ROLE', 'No role of yours allows queries')],
    ['an empty list', () => jsonResponse(200, envelope({ kinds: [], operators: [] }))],
  ])('says that a role is needed for %s', async (_, response) => {
    serve(() => answer([]), response)
    renderView()
    expect(await screen.findByText('A role is needed')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Ask' })).toBeNull()
  })
})

describe('QueryView answer', () => {
  const mixed = () =>
    answer(
      [
        device('a', 'answered', { observed_at: '2026-12-30T11:00:00Z', rows: [row] }),
        device('b', 'partial', { rows: [row], reason: 'the controller cut the answer: 8 MiB' }),
        device('c', 'answered', { observed_at: '2026-12-30T13:00:00Z' }),
        device('d', 'not_reached', { last_seen: '2026-12-29T09:00:00Z', reason: 'no connection' }),
        device('e', 'not_reached'),
        device('f', 'failed', { reason: 'it broke' }),
        device('g', 'no_data'),
        device('h', 'not_available', { reason: 'no query for plan9' }),
        device('i', 'refused', { reason: 'your roles do not allow this' }),
        device('j', 'exploded'),
      ],
      { summary: { unknown_ids: 2 } },
    )

  it('lists every device under its outcome', async () => {
    serve(mixed)
    renderView()
    await ask()
    const head = await screen.findByText(/^10 devices/)
    expect(head).toHaveTextContent(
      '10 devices · 2 with rows · 1 partial · 2 answered · 2 not reached · 2 failed · 1 no data · 1 not available · 1 refused · 2 ids named no device you can see',
    )
    expect(screen.getByText(/Stored facts · asked .* · os · tag:edge/)).toBeInTheDocument()
    expect(group('Partial')).toHaveTextContent(/host-b.*8 MiB/)
    expect(group('Answered, no matching rows')).toHaveTextContent(/host-c.*facts: 1h ago/)
    expect(group('Not reached')).toHaveTextContent(/host-d.*last seen 1d ago · no connection/)
    expect(group('Not reached')).toHaveTextContent(/host-e.*no check-in recorded/)
    expect(group('Failed')).toHaveTextContent(/host-f.*it broke/)
    expect(group('Failed')).toHaveTextContent(/host-j.*no outcome this page knows/)
    expect(group('No data')).toHaveTextContent('host-g')
    expect(group('Not available')).toHaveTextContent(/host-h.*no query for plan9/)
    expect(group('Refused')).toHaveTextContent(/host-i.*do not allow/)

    const table = screen.getByRole('table', { name: 'Rows' })
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual([
      'Device',
      'Age',
      'version',
      'name',
    ])
    const [, first, second] = within(table).getAllByRole('row')
    expect(first).toHaveTextContent(/host-aa3h ago12linux/)
    expect(second).toHaveTextContent(/host-bbpartialtime unknown/)
    expect(within(first!).getByRole('link', { name: 'host-a' })).toHaveAttribute('href', '/stewards/a')
    expect(screen.queryByText('acme-corp')).toBeNull()
  })

  it('renders text from devices literally and shows the tenant when there are several', async () => {
    const hostile = '<img src=x onerror=alert(1)>'
    serve(() =>
      answer(
        [
          device('a', 'answered', { hostname: hostile, rows: [{ name: hostile, version: '' }] }),
          device('b', 'failed', { tenant_id: 'vendor-a', reason: '<b>bad</b>' }),
          null,
        ],
        { source: 'live' },
      ),
    )
    const { container } = renderView()
    await ask()
    expect(await screen.findByRole('link', { name: hostile })).toBeInTheDocument()
    expect(screen.getByText(/^Live · asked/)).toBeInTheDocument()
    expect(screen.getByRole('table')).toHaveTextContent(`—${hostile}`)
    expect(group('Failed')).toHaveTextContent('<b>bad</b>')
    expect(group('Failed')).toHaveTextContent('unreadable entry')
    expect(screen.getByText('vendor-a')).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()
    expect(within(group('Failed')).queryByText('bad', { exact: true })).toBeNull()
  })

  const twoSources = () => [
    device('a', 'answered', { source: 'stored', rows: [row] }),
    device('b', 'answered', { source: 'live' }),
  ]

  it('shows the source of each device of a mixed answer', async () => {
    serve(() => answer(twoSources(), { source: 'mixed' }))
    renderView()
    await ask()
    await screen.findByRole('table', { name: 'Rows' })
    expect(within(screen.getByRole('table', { name: 'Rows' })).getByText('stored')).toBeInTheDocument()
    expect(within(group('Answered, no matching rows')).getByText('live')).toBeInTheDocument()
  })

  it('shows no source per device when all have the same', async () => {
    serve(() => answer(twoSources(), { source: 'stored' }))
    renderView()
    await ask()
    await screen.findByRole('table', { name: 'Rows' })
    expect(within(screen.getByRole('table', { name: 'Rows' })).queryByText('stored')).toBeNull()
    expect(within(group('Answered, no matching rows')).queryByText('live')).toBeNull()
  })

  it('shows the source of a mixed answer and its notes', async () => {
    const note = 'Windows: the list holds the programs installed for the whole machine. <b>not markup</b>'
    serve(() => answer([device('a', 'answered', { source: 'stored', rows: [row] })], { source: 'mixed', notes: [note] }))
    renderView()
    await ask()
    expect(await screen.findByText(/^Live and stored facts · asked/)).toBeInTheDocument()
    expect(screen.getByText(note)).toBeInTheDocument()
  })

  it('says how a mixed kind is answered', async () => {
    const software = { name: 'software', description: 'Installed software.', source: 'mixed', columns: columns('name') }
    serve(
      () => answer([]),
      () => jsonResponse(200, envelope({ ...kinds, kinds: [software] })),
    )
    renderView()
    await screen.findByLabelText('Fact kind')
    expect(
      screen.getByText(/Installed software\. Answered live or from stored facts, by platform\./),
    ).toBeInTheDocument()
  })

  it('renders 200 rows at a time', async () => {
    serve(() => answer([device('a', 'answered', { rows: Array.from({ length: 450 }, () => row) })]))
    renderView()
    await ask()
    await screen.findByRole('table')
    // Counted in the DOM: a role query over hundreds of rows is slow in jsdom.
    const rows = () => screen.getByRole('table').querySelectorAll('tbody tr').length
    expect(rows()).toBe(200)
    click('Show more')
    expect(rows()).toBe(400)
    click('Show more')
    expect(rows()).toBe(450)
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull()
  })

  it('gives the age of the facts of a partial device without rows', async () => {
    serve(() => answer([device('a', 'partial', { reason: 'cut', observed_at: '2026-12-30T11:00:00Z' })]))
    renderView()
    await ask()
    await screen.findByRole('region', { name: 'Partial' })
    expect(group('Partial')).toHaveTextContent(/0 rows · cut · facts: \d+[a-z]+ ago/)
  })

  it('lists 200 devices of a group at a time and still counts all of them', async () => {
    serve(() => answer(Array.from({ length: 250 }, (_, i) => device(`d-${i}`, 'not_reached'))))
    renderView()
    await ask()
    const items = () => group('Not reached').querySelectorAll('li').length
    await screen.findByRole('button', { name: 'Show more' })
    expect(items()).toBe(200)
    expect(group('Not reached')).toHaveTextContent('Not reached · 250')
    click('Show more')
    expect(items()).toBe(250)
  })

  it('narrows to the devices with rows, then returns to the selector', async () => {
    serve(mixed)
    renderView()
    await ask()
    fireEvent.click(await screen.findByRole('button', { name: 'Ask only these 2 devices' }))
    expect(screen.getByText('2 devices of an earlier answer')).toBeInTheDocument()
    expect(screen.queryByRole('textbox', { name: 'Devices' })).toBeNull()
    set('Fact kind', 'uptime')
    click('Add filter')
    set('Filter 1 value', '3')
    click('Ask')
    await waitFor(() => expect(queryCalls()).toHaveLength(2))
    expect(bodyOf(1)).toEqual({
      kind: 'uptime',
      filters: [{ column: 'days', op: 'equals', value: '3' }],
      devices: ['a', 'b'],
    })
    expect(await screen.findByText(/uptime · 2 devices of an earlier answer/)).toBeInTheDocument()
    click('Use a selector instead')
    expect(screen.getByRole('textbox', { name: 'Devices' })).toHaveValue('tag:edge')
  })

  it('says when it is asking', async () => {
    serve(() => new Promise<Response>(() => {}))
    renderView()
    await ask()
    expect(screen.getByRole('button', { name: 'Asking…' })).toBeDisabled()
    expect(screen.getByText(/^Asking\./)).toBeInTheDocument()
  })
})

describe('QueryView refusals', () => {
  it.each([
    [400, 'INVALID_SELECTOR', 'Unknown selector key', 'Not asked.'],
    [400, 'INVALID_QUESTION', 'The column is not known', 'Not asked.'],
    [403, 'KIND_NOT_ALLOWED', 'Your roles do not allow this kind of question', 'Not asked.'],
    [403, 'CROSS_TENANT', 'The tenant is outside yours', 'Not asked.'],
    [503, 'QUERY_BUSY', 'Too many questions are running, try again in a few seconds', 'could not take'],
    [503, 'AUDIT_UNAVAILABLE', 'The question could not be recorded', 'could not take'],
    [500, 'INTERNAL_ERROR', 'Failed to answer the question', 'Could not ask'],
  ])('shows the controller message of %i %s', async (status, code, message, title) => {
    serve(() => refused(status, code, message))
    renderView()
    await ask()
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(message)
    expect(alert).toHaveTextContent(title)
    expect(screen.getByRole('button', { name: 'Ask' })).toBeEnabled()
  })

  it('shows the seconds to wait of a 429', async () => {
    serve(() => refused(429, 'QUERY_LIMIT_REACHED', 'Too many questions in a minute; try again later', { 'Retry-After': '42' }))
    renderView()
    await ask()
    expect(await screen.findByRole('alert')).toHaveTextContent('Too many questions in a minute; try again later (in 42 seconds)')
  })

  it.each([
    ['a network error', () => Promise.reject<Response>(new Error('down'))],
    ['an unexpected body', () => jsonResponse(200, envelope({ devices: 'none' }))],
  ])('reports %s', async (_, response) => {
    serve(response)
    renderView()
    await ask()
    expect(await screen.findByRole('alert')).toHaveTextContent('no usable answer')
  })

  it('a cancelled passkey tap asks nothing', async () => {
    serve(() =>
      jsonResponse(
        401,
        { error: 'step_up_required' },
        { 'WWW-Authenticate': 'CFGMS-StepUp realm="cfgms", required="strong", presence="required"' },
      ),
    )
    renderView()
    await ask()
    fireEvent.click(await screen.findByTestId('step-up-cancel-btn'))
    expect(await screen.findByRole('alert')).toHaveTextContent(/passkey check or tenant crossing was cancelled/)
    expect(queryCalls()).toHaveLength(1)
  })
})

describe('QueryView raw query', () => {
  const rawTables = [
    { name: 'os_version', platforms: ['linux', 'windows'], columns: ['name', 'version'] },
    { name: 'uptime', platforms: ['darwin'], columns: ['days'] },
  ]
  const rawKinds = (over: Record<string, unknown> = {}) => () =>
    jsonResponse(200, envelope({ ...kinds, raw: true, raw_tables: rawTables, ...over }))
  const rawAnswer = () =>
    answer(
      [
        device('a', 'answered', { rows: [{ name: 'linux', version: '12' }] }),
        device('b', 'answered', { rows: [{ name: 'win', arch: 'x64' }] }),
        device('c', 'answered'),
      ],
      { kind: 'raw', source: 'live', columns: ['name', 'version', 'arch'] },
    )
  const sql = 'SELECT name\nFROM os_version'
  const chooseRaw = async () => fireEvent.click(await screen.findByRole('radio', { name: 'Raw query' }))
  const chooseKinds = () => fireEvent.click(screen.getByRole('radio', { name: 'By kind' }))

  it('offers no raw query when the account may not send one', async () => {
    serve(() => answer([]))
    renderView()
    await screen.findByLabelText('Fact kind')
    expect(screen.queryByRole('radio')).toBeNull()
    expect(screen.queryByLabelText('SQL')).toBeNull()
  })

  it('shows the field and the tables, and filters them by table or column', async () => {
    serve(() => answer([]), rawKinds())
    renderView()
    await chooseRaw()
    expect(screen.queryByLabelText('Fact kind')).toBeNull()
    expect(screen.getByLabelText('SQL').tagName).toBe('TEXTAREA')
    const tables = () => screen.getByRole('list', { name: 'Raw query tables' })
    expect(tables()).toHaveTextContent(/os_versionlinux, windowsname, version.*uptimedarwindays/)
    set('Tables', 'DAYS')
    expect(tables()).not.toHaveTextContent('os_version')
    expect(tables()).toHaveTextContent('uptime')
    set('Tables', 'os_ver')
    expect(tables()).not.toHaveTextContent('uptime')
    set('Tables', 'nothing')
    expect(screen.getByText('No table matches.')).toBeInTheDocument()
    expect(fireEvent.keyDown(screen.getByLabelText('Tables'), { key: 'Enter' })).toBe(false)
  })

  it('sends the SQL and the selector, and shows columns that differ per device', async () => {
    serve(rawAnswer, rawKinds())
    renderView()
    await chooseRaw()
    set('SQL', sql)
    set('Devices', 'tag:edge')
    click('Ask')
    const table = await screen.findByRole('table', { name: 'Rows' })
    expect(urlOf(0)).toBe(rawUrl)
    expect(bodyOf(0)).toEqual({ sql, selector: 'tag:edge' })
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual([
      'Device',
      'Age',
      'name',
      'version',
      'arch',
    ])
    const [, first, second] = within(table).getAllByRole('row')
    expect(first).toHaveTextContent(/linux12—$/)
    expect(second).toHaveTextContent(/win—x64$/)
    expect(group('Answered, no matching rows')).toHaveTextContent('host-c')
    expect(screen.getByText(/Live · asked .* · raw query · tag:edge/)).toBeInTheDocument()
  })

  it.each([
    ['Ctrl', { ctrlKey: true }],
    ['Cmd', { metaKey: true }],
  ])('asks with %s+Enter, and not with Enter alone', async (_, keys) => {
    serve(() => answer([]), rawKinds())
    renderView()
    await chooseRaw()
    set('SQL', sql)
    set('Devices', 'all')
    fireEvent.keyDown(screen.getByLabelText('SQL'), { key: 'Enter' })
    expect(queryCalls()).toHaveLength(0)
    fireEvent.keyDown(screen.getByLabelText('SQL'), { key: 'Enter', ...keys })
    fireEvent.keyDown(screen.getByLabelText('SQL'), { key: 'Enter', ...keys })
    await screen.findByText('No devices matched')
    expect(queryCalls()).toHaveLength(1)
    expect(bodyOf(0)).toEqual({ sql, selector: 'all' })
  })

  it('does not ask without a query', async () => {
    serve(() => answer([]), rawKinds())
    renderView()
    await chooseRaw()
    set('SQL', '  ')
    set('Devices', 'all')
    click('Ask')
    expect(screen.getByRole('alert')).toHaveTextContent('A query is required')
    expect(queryCalls()).toHaveLength(0)
  })

  it.each([
    [400, 'QUERY_REFUSED', 'query refused: table shadow is not allowed'],
    [403, 'RAW_NOT_ALLOWED', 'Your roles do not allow raw queries for these devices'],
  ])('shows the message of %i %s beside the field and keeps the text', async (status, code, message) => {
    serve(() => refused(status, code, message), rawKinds())
    renderView()
    await chooseRaw()
    set('SQL', sql)
    set('Devices', 'all')
    click('Ask')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(message)
    expect(alert.parentElement).toContainElement(screen.getByLabelText('SQL'))
    expect(screen.getByLabelText('SQL')).toHaveValue(sql)
    chooseKinds()
    expect(screen.queryByRole('alert')).toBeNull()
    await chooseRaw()
    expect(screen.getByLabelText('SQL')).toHaveValue(sql)
  })

  it('narrows a raw answer, keeps the text and asks a kind or the SQL of the same devices', async () => {
    serve(rawAnswer, rawKinds())
    renderView()
    await chooseRaw()
    set('SQL', sql)
    set('Devices', 'all')
    click('Ask')
    fireEvent.click(await screen.findByRole('button', { name: 'Ask only these 2 devices' }))
    expect(screen.getByLabelText('SQL')).toHaveValue(sql)
    chooseKinds()
    click('Ask')
    await waitFor(() => expect(queryCalls()).toHaveLength(2))
    expect(urlOf(1)).toBe(queryUrl)
    expect(bodyOf(1)).toEqual({ kind: 'os', filters: [], devices: ['a', 'b'] })
  })

  it('narrows the answer of a kind to a raw query', async () => {
    serve(rawAnswer, rawKinds())
    renderView()
    await ask()
    fireEvent.click(await screen.findByRole('button', { name: 'Ask only these 2 devices' }))
    await chooseRaw()
    set('SQL', sql)
    click('Ask')
    await waitFor(() => expect(queryCalls()).toHaveLength(2))
    expect(urlOf(1)).toBe(rawUrl)
    expect(bodyOf(1)).toEqual({ sql, devices: ['a', 'b'] })
  })

  it('has only the raw query when the account has no kind', async () => {
    serve(() => answer([]), rawKinds({ kinds: [] }))
    renderView()
    expect(await screen.findByLabelText('SQL')).toBeInTheDocument()
    expect(screen.queryByRole('radio')).toBeNull()
    expect(screen.queryByLabelText('Fact kind')).toBeNull()
  })
})

describe('QueryView greater and less', () => {
  const column = (name: string, order?: string) => ({ name, description: name, ...(order ? { order } : {}) })
  const ordered = {
    ...kinds,
    kinds: [
      {
        name: 'os',
        description: 'Operating system.',
        source: 'stored',
        columns: [
          column('name'),
          column('version', 'version'),
          column('kernel_version', 'release'),
          column('cores', 'number'),
        ],
      },
      { name: 'uptime', description: 'Time since start.', source: 'live', columns: [column('version')] },
    ],
  }
  const orderedKinds = () => jsonResponse(200, envelope(ordered))
  const options = () =>
    Array.from((screen.getByLabelText('Filter 1 operator') as HTMLSelectElement).options).map((o) => o.value)
  const hint = 'a version, such as 10.0.19045'
  async function addFilter() {
    serve(() => answer([]), orderedKinds)
    renderView()
    await screen.findByLabelText('Fact kind')
    click('Add filter')
  }

  it('offers greater and less only for a column with an order', async () => {
    await addFilter()
    expect(options()).toEqual(['equals', 'not_equals', 'contains', 'starts_with'])
    set('Filter 1 column', 'version')
    expect(options()).toContain('greater')
    expect(options()).toContain('less')
    set('Filter 1 column', 'cores')
    expect(options()).toContain('greater')
  })

  it.each(['greater', 'less'])('falls back from %s on a column without an order', async (op) => {
    await addFilter()
    set('Filter 1 column', 'version')
    set('Filter 1 operator', op)
    set('Filter 1 column', 'cores')
    expect(screen.getByLabelText('Filter 1 operator')).toHaveValue(op)
    set('Filter 1 column', 'name')
    expect(screen.getByLabelText('Filter 1 operator')).toHaveValue('equals')
    await ask()
    await screen.findByText('No devices matched')
    expect(bodyOf(0)).toMatchObject({ filters: [{ column: 'name', op: 'equals', value: '' }] })
  })

  it('falls back when the column of the new kind has no order', async () => {
    await addFilter()
    set('Filter 1 column', 'version')
    set('Filter 1 operator', 'less')
    set('Fact kind', 'uptime')
    expect(screen.getByLabelText('Filter 1 operator')).toHaveValue('equals')
  })

  it('says what a version looks like for greater and less on a version column', async () => {
    await addFilter()
    set('Filter 1 column', 'version')
    expect(screen.queryByText(hint)).toBeNull()
    set('Filter 1 operator', 'greater')
    expect(screen.getByLabelText('Filter 1 value')).toHaveAccessibleDescription(hint)
    set('Filter 1 column', 'kernel_version')
    expect(screen.getByLabelText('Filter 1 operator')).toHaveValue('greater')
    expect(screen.getByLabelText('Filter 1 value')).toHaveAccessibleDescription(hint)
    set('Filter 1 column', 'cores')
    expect(screen.queryByText(hint)).toBeNull()
  })
})

describe('QueryView rows not compared', () => {
  const unordered = 'version or number has no order that is known'

  it('gives the sum, and the count of each device', async () => {
    serve(() =>
      answer(
        [
          device('a', 'answered', { rows: [row], not_compared: 3 }),
          device('b', 'answered', { observed_at: '2026-12-30T13:00:00Z', not_compared: 12 }),
          device('c', 'partial', { reason: 'cut', not_compared: 1 }),
          device('d', 'failed', { reason: 'it broke', not_compared: 2 }),
          device('e', 'answered'),
        ],
        { summary: { not_compared: 18 } },
      ),
    )
    renderView()
    await ask()
    expect(
      await screen.findByText(`18 rows could not be compared: their ${unordered}. They are not shown.`),
    ).toBeInTheDocument()
    expect(screen.getByRole('table', { name: 'Rows' })).toHaveTextContent('3 rows could not be compared')
    const none = group('Answered, no matching rows')
    const [b, e] = within(none).getAllByRole('listitem')
    expect(b).toHaveTextContent(/no matching rows; 12 rows could not be compared · facts: 1h ago/)
    expect(e).not.toHaveTextContent('compared')
    expect(group('Partial')).toHaveTextContent('0 rows · cut · 1 row could not be compared · facts:')
    expect(group('Failed')).toHaveTextContent('it broke · 2 rows could not be compared')
    // Narrowing takes the devices that have rows.
    expect(screen.getByRole('button', { name: 'Ask only this device' })).toBeInTheDocument()
  })

  it('says one row in the singular', async () => {
    serve(() => answer([device('a', 'answered', { not_compared: 1 })], { summary: { not_compared: 1 } }))
    renderView()
    await ask()
    expect(
      await screen.findByText(`1 row could not be compared: its ${unordered}. It is not shown.`),
    ).toBeInTheDocument()
    expect(group('Answered, no matching rows')).toHaveTextContent('no matching rows; 1 row could not be compared')
  })

  it.each([{}, { summary: { not_compared: 0 } }])('says nothing for %o', async (extra) => {
    serve(() => answer([device('a', 'answered', { rows: [row] })], extra))
    renderView()
    await ask()
    await screen.findByRole('table', { name: 'Rows' })
    expect(screen.queryByText(/compared/)).toBeNull()
  })
})
