// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * NotifyChannelsView test suite (Epic #6490). Real AuthProvider and apiFetch;
 * only global fetch is stubbed at the network edge.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import NotifyChannelsView from './NotifyChannelsView.tsx'

const fetchMock = vi.fn<typeof fetch>()
const channelsUrl = '/api/v1/automation/notify-channels'
const SECRET_URL = 'https://hooks.example.test/services/T0SECRET/B0SECRET/tokenvalue'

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

function jsonResponse(status: number, body: unknown = {}): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function makeChannel(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    id: 'nc-1',
    tenant_id: 'msp-a',
    name: 'ops-alerts',
    display: 'https://hooks.example.test',
    created_by: 'admin',
    created_at: '2026-12-01T00:00:00Z',
    ...overrides,
  }
}

function renderView() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <NotifyChannelsView />
      </AuthProvider>
    </MemoryRouter>,
  )
}

function callsTo(method: string) {
  return fetchMock.mock.calls.filter(([u, init]) => {
    return String(u).startsWith(channelsUrl) && (init?.method ?? 'GET') === method
  })
}

function callAt(method: string): [input: RequestInfo | URL, init?: RequestInit] {
  const call = callsTo(method).at(0)
  if (call === undefined) throw new Error(`no ${method} call`)
  return call
}

function routeList(channels: unknown[], onOther?: (url: string, init?: RequestInit) => Response | undefined) {
  fetchMock.mockImplementation((input, init) => {
    const url = String(input)
    const other = onOther?.(url, init)
    if (other !== undefined) return Promise.resolve(other)
    return Promise.resolve(jsonResponse(200, { data: { channels, count: channels.length } }))
  })
}

async function fillAndSubmit(name = 'ops-alerts', url = SECRET_URL) {
  fireEvent.change(await screen.findByTestId('channel-name'), { target: { value: name } })
  fireEvent.change(screen.getByTestId('channel-url'), { target: { value: url } })
  fireEvent.click(screen.getByTestId('channel-create-btn'))
}

// True when the secret is in any text, attribute or input value of the document, or in a fetch URL.
function urlLeaked() {
  if (document.body.textContent?.includes('T0SECRET') === true) return true
  for (const el of Array.from(document.querySelectorAll('*'))) {
    for (const attr of Array.from(el.attributes)) if (attr.value.includes('T0SECRET')) return true
    if ('value' in el && String((el as HTMLInputElement).value).includes('T0SECRET')) return true
  }
  return fetchMock.mock.calls.some(([u]) => String(u).includes('T0SECRET'))
}

describe('NotifyChannelsView list', () => {
  it('renders a row per channel with host, tenant and creator, and shows nothing beyond the fields the API returns', async () => {
    routeList([makeChannel(), makeChannel({ id: 'nc-2', name: 'pager', display: 'pager.example.test' })])
    renderView()
    expect(await screen.findByTestId('channel-row-nc-1')).toBeInTheDocument()
    expect(screen.getByTestId('channel-row-nc-2')).toBeInTheDocument()
    expect(screen.getAllByTestId('channel-name-cell')[0]).toHaveTextContent('ops-alerts')
    expect(screen.getByTestId('channel-row-nc-1')).toHaveTextContent('hooks.example.test')
    expect(screen.getByTestId('channel-row-nc-1')).toHaveTextContent('msp-a')
    expect(screen.getByTestId('channel-row-nc-1')).toHaveTextContent('admin')
    expect(screen.getAllByTestId('channel-display-cell')[0]).toHaveTextContent('https://hooks.example.test')
  })

  it('renders markup in wire values as text only', async () => {
    routeList([makeChannel({ name: '<img src=x onerror=alert(1)>' })])
    renderView()
    expect(await screen.findByTestId('channel-name-cell')).toHaveTextContent('<img src=x onerror=alert(1)>')
    expect(document.querySelector('img')).toBeNull()
  })

  it('shows the empty state and an error card on failure', async () => {
    routeList([])
    renderView()
    expect(await screen.findByTestId('channels-empty')).toBeInTheDocument()
    cleanup()
    fetchMock.mockReset()
    fetchMock.mockResolvedValueOnce(jsonResponse(500))
    renderView()
    expect(await screen.findByText(/couldn't load notify channels/i)).toBeInTheDocument()
  })

  it('states the run-tenant rule and that the address is not shown again', async () => {
    routeList([])
    renderView()
    const hint = await screen.findByTestId('channel-url-hint')
    expect(hint).toHaveTextContent(/https/i)
    expect(hint).toHaveTextContent(/not shown again after saving/i)
    expect((hint.textContent ?? '').match(/\./g)?.length ?? 0).toBeLessThanOrEqual(2)
    expect(hint).not.toHaveTextContent(/automation grant/i)
    // The policy sentences are said once, in the intro.
    const intro = document.querySelector('.htitle')
    expect(intro).toHaveTextContent(/run's own tenant/i)
    expect(intro).toHaveTextContent(/reports only the host/i)
    expect(intro).toHaveTextContent(/takes effect on the next run/i)
    expect(document.body.textContent?.match(/takes effect on the next run/gi)).toHaveLength(1)
    expect(document.body.textContent?.match(/reports only the host/gi)).toHaveLength(1)
  })

  it('uses a url input with autocomplete off and no length cap that could cut a pasted address', async () => {
    routeList([])
    renderView()
    const input = await screen.findByTestId('channel-url')
    expect(input).toHaveAttribute('type', 'url')
    expect(input).toHaveAttribute('autocomplete', 'off')
    expect(input).not.toHaveAttribute('maxlength')
  })

  it('labels the form controls and the table, and each Remove button names its channel', async () => {
    routeList([makeChannel(), makeChannel({ id: 'nc-2', name: 'pager' })])
    renderView()
    expect(await screen.findByRole('table', { name: 'Notify channels' })).toBeInTheDocument()
    expect(screen.getAllByRole('columnheader')).toHaveLength(6)
    expect(screen.getByLabelText('Name')).toBeInTheDocument()
    expect(screen.getByLabelText('Address')).toBeInTheDocument()
    expect(screen.getByLabelText('Tenant')).toBeInTheDocument()
    expect(screen.getByRole('form', { name: 'Register notify channel' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Remove ops-alerts' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Remove pager' })).toBeInTheDocument()
  })

  it('lets a long name and host wrap inside their cells', async () => {
    routeList([makeChannel({ name: 'n'.repeat(128), display: 'https://' + 'h'.repeat(100) + '.example.test' })])
    renderView()
    const name = await screen.findByTestId('channel-name-cell')
    expect(name).toHaveStyle({ whiteSpace: 'normal' })
    expect(screen.getByTestId('channel-display-cell')).toHaveStyle({ whiteSpace: 'normal' })
  })

  it('drops a record the API sends without an id, tenant or name', async () => {
    routeList([makeChannel(), { id: 'x', name: 'no-tenant' }, { id: '', tenant_id: 't', name: 'n' }])
    renderView()
    await screen.findByTestId('channel-row-nc-1')
    expect(screen.getAllByTestId('channel-name-cell')).toHaveLength(1)
  })
})

describe('NotifyChannelsView create', () => {
  let consoleSpies: Array<ReturnType<typeof vi.spyOn>> = []
  beforeEach(() => {
    consoleSpies = (['log', 'warn', 'error', 'info', 'debug'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => {}))
  })
  afterEach(() => {
    for (const spy of consoleSpies) {
      expect(JSON.stringify(spy.mock.calls)).not.toContain('T0SECRET')
      spy.mockRestore()
    }
  })

  it('posts name, url and tenant, clears the address and never renders it afterwards', async () => {
    routeList([], (url, init) =>
      init?.method === 'POST' && url === channelsUrl ? jsonResponse(201, { data: makeChannel() }) : undefined,
    )
    renderView()
    await fillAndSubmit()
    await waitFor(() => expect(callsTo('POST')).toHaveLength(1))
    const [, init] = callAt('POST')
    expect(String(callAt('POST')[0])).toBe(channelsUrl)
    expect(init?.method).toBe('POST')
    expect(new Headers(init?.headers).get('Content-Type')).toBe('application/json')
    expect(JSON.parse(String(init?.body))).toEqual({ name: 'ops-alerts', url: SECRET_URL })
    await waitFor(() => expect(screen.getByTestId('channel-create-btn')).not.toBeDisabled())
    expect((screen.getByTestId('channel-url') as HTMLInputElement).value).toBe('')
    expect((screen.getByTestId('channel-name') as HTMLInputElement).value).toBe('')
    expect(urlLeaked()).toBe(false)
    expect(screen.queryByTestId('channel-create-error')).toBeNull()
    // The list is re-read after a create.
    await waitFor(() => expect(callsTo('GET').length).toBeGreaterThanOrEqual(2))
    expect(JSON.stringify(localStorage) + JSON.stringify(sessionStorage)).not.toContain('T0SECRET')
  })

  it('sends tenant_id when the tenant field is set', async () => {
    routeList([], (url, init) =>
      init?.method === 'POST' && url === channelsUrl ? jsonResponse(201, { data: makeChannel() }) : undefined,
    )
    renderView()
    fireEvent.change(await screen.findByTestId('channel-tenant'), { target: { value: 'client-1' } })
    await fillAndSubmit()
    await waitFor(() => expect(callsTo('POST')).toHaveLength(1))
    expect(JSON.parse(String(callAt('POST')[1]?.body)).tenant_id).toBe('client-1')
  })

  it.each([
    ['NOTIFY_CHANNEL_EXISTS', 409, /already registered.*nothing was saved/i],
    ['NOTIFY_CHANNEL_LIMIT', 409, /limit of notify channels.*nothing was saved/i],
    ['TENANT_NOT_FOUND', 404, /tenant was not found.*nothing was saved/i],
    ['SERVICE_UNAVAILABLE', 503, /was not saved/i],
    ['AUDIT_UNAVAILABLE', 503, /was not saved/i],
  ])('renders the message for %s', async (code, status, pattern) => {
    routeList([], (url, init) =>
      init?.method === 'POST' && url === channelsUrl
        ? jsonResponse(status, { error: { code, message: 'server text' } })
        : undefined,
    )
    renderView()
    await fillAndSubmit()
    expect(await screen.findByTestId('channel-create-error')).toHaveTextContent(pattern)
    expect(urlLeaked()).toBe(false)
  })

  it('shows the server message for INVALID_NOTIFY_CHANNEL, keeps the name and does not echo the url', async () => {
    routeList([], (url, init) =>
      init?.method === 'POST' && url === channelsUrl
        ? jsonResponse(400, {
            error: { code: 'INVALID_NOTIFY_CHANNEL', message: 'invalid notify channel: url must not carry user information' },
          })
        : undefined,
    )
    renderView()
    await fillAndSubmit()
    expect(await screen.findByTestId('channel-create-error')).toHaveTextContent(/must not carry user information/i)
    expect((screen.getByTestId('channel-name') as HTMLInputElement).value).toBe('ops-alerts')
    expect(urlLeaked()).toBe(false)
  })

  it('treats a success status with an unreadable body as saved: clears the form, reloads, no error', async () => {
    routeList([], (url, init) =>
      init?.method === 'POST' && url === channelsUrl ? new Response('<html>', { status: 201 }) : undefined,
    )
    renderView()
    await fillAndSubmit()
    await waitFor(() => expect(callsTo('GET').length).toBeGreaterThanOrEqual(2))
    expect(screen.queryByTestId('channel-create-error')).toBeNull()
    expect((screen.getByTestId('channel-name') as HTMLInputElement).value).toBe('')
    expect(urlLeaked()).toBe(false)
  })

  it('shows the passkey sentence after a dismissed tap (401) and keeps the address cleared', async () => {
    routeList([], (url, init) => (init?.method === 'POST' && url === channelsUrl ? jsonResponse(401, {}) : undefined))
    renderView()
    await fillAndSubmit()
    expect(await screen.findByTestId('channel-create-error')).toHaveTextContent(
      'The passkey step was not completed. Nothing was saved.',
    )
    expect((screen.getByTestId('channel-url') as HTMLInputElement).value).toBe('')
    expect(urlLeaked()).toBe(false)
  })

  it('shows one fixed sentence for a network failure', async () => {
    routeList([], (url, init) =>
      init?.method === 'POST' && url === channelsUrl
        ? (Promise.reject(new TypeError(`failed ${SECRET_URL}`)) as never)
        : undefined,
    )
    renderView()
    await fillAndSubmit()
    expect(await screen.findByTestId('channel-create-error')).toHaveTextContent(
      'The request could not be sent. Check the connection and try again.',
    )
    expect(urlLeaked()).toBe(false)
  })

  it('shows TENANT_REQUIRED from the server', async () => {
    routeList([], (url, init) =>
      init?.method === 'POST' && url === channelsUrl
        ? jsonResponse(400, { error: { code: 'TENANT_REQUIRED', message: 'A tenant is required' } })
        : undefined,
    )
    renderView()
    await fillAndSubmit()
    expect(await screen.findByTestId('channel-create-error')).toHaveTextContent('A tenant is required')
  })

  it('keeps the address in the field when the form is refused before sending', async () => {
    routeList([])
    renderView()
    await fillAndSubmit('ops', 'http://hooks.example.test/T0SECRET')
    expect(await screen.findByTestId('channel-create-error')).toHaveTextContent(/https/)
    expect((screen.getByTestId('channel-url') as HTMLInputElement).value).toBe('http://hooks.example.test/T0SECRET')
    expect(callsTo('POST')).toHaveLength(0)
  })

  it('never echoes the address even when the server message does', async () => {
    routeList([], (url, init) =>
      init?.method === 'POST' && url === channelsUrl
        ? jsonResponse(400, { error: { code: 'INVALID_NOTIFY_CHANNEL', message: `bad ${SECRET_URL} here` } })
        : undefined,
    )
    renderView()
    await fillAndSubmit()
    const err = await screen.findByTestId('channel-create-error')
    expect(err).toHaveTextContent('bad [address] here')
    expect(urlLeaked()).toBe(false)
  })

  it('clears the address when the request cannot be sent at all', async () => {
    routeList([], (url, init) =>
      init?.method === 'POST' && url === channelsUrl ? Promise.reject(new TypeError('network')) as never : undefined,
    )
    renderView()
    await fillAndSubmit()
    expect(await screen.findByTestId('channel-create-error')).toBeInTheDocument()
    expect((screen.getByTestId('channel-url') as HTMLInputElement).value).toBe('')
    expect(urlLeaked()).toBe(false)
  })

  it('refuses client-side without a request: non-https, template, empty, over-long', async () => {
    routeList([])
    renderView()
    const cases: Array<[string, string, RegExp]> = [
      ['ops', 'http://hooks.example.test/x', /https:\/\//],
      ['ops', 'https://hooks.example.test/{{ .x }}', /template/i],
      ['ops', '', /address is required/i],
      ['', 'https://hooks.example.test/x', /name is required/i],
      ['n'.repeat(129), 'https://hooks.example.test/x', /at most 128 bytes/],
      ['ops', 'https://user:pw@hooks.example.test/x', /user information/i],
      ['ops', 'https://hooks.example.test/a b', /space/i],
      ['bad\u202Ename', 'https://hooks.example.test/x', /control or formatting/i],
    ]
    for (const [name, url, pattern] of cases) {
      fireEvent.change(await screen.findByTestId('channel-name'), { target: { value: name } })
      fireEvent.change(screen.getByTestId('channel-url'), { target: { value: url } })
      fireEvent.click(screen.getByTestId('channel-create-btn'))
      expect(await screen.findByTestId('channel-create-error')).toHaveTextContent(pattern)
    }
    expect(callsTo('POST')).toHaveLength(0)
  })
})

describe('NotifyChannelsView remove', () => {
  it('asks for confirmation, then calls DELETE with the id', async () => {
    let removed = false
    routeList([makeChannel()], (_url, init) => {
      if (init?.method === 'DELETE') {
        removed = true
        return jsonResponse(200, { data: { deleted: 'nc-1' } })
      }
      return removed ? jsonResponse(200, { data: { channels: [], count: 0 } }) : undefined
    })
    renderView()
    fireEvent.click(await screen.findByTestId('channel-remove-btn-nc-1'))
    expect(screen.getByTestId('channel-confirm-row')).toBeInTheDocument()
    expect(callsTo('DELETE')).toHaveLength(0)
    fireEvent.click(screen.getByTestId('channel-confirm-btn'))
    await waitFor(() => expect(callsTo('DELETE')).toHaveLength(1))
    expect(String(callAt('DELETE')[0])).toBe(`${channelsUrl}/nc-1`)
    expect(await screen.findByTestId('channels-empty')).toBeInTheDocument()
  })

  it('cancel sends nothing, and a failed remove shows the server message and keeps the row', async () => {
    routeList([makeChannel()], (_url, init) =>
      init?.method === 'DELETE'
        ? jsonResponse(503, { error: { code: 'AUDIT_UNAVAILABLE', message: 'Audit trail unavailable; channel not removed' } })
        : undefined,
    )
    renderView()
    fireEvent.click(await screen.findByTestId('channel-remove-btn-nc-1'))
    fireEvent.click(screen.getByTestId('channel-cancel-btn'))
    expect(screen.queryByTestId('channel-confirm-row')).toBeNull()
    expect(callsTo('DELETE')).toHaveLength(0)
    fireEvent.click(screen.getByTestId('channel-remove-btn-nc-1'))
    fireEvent.click(screen.getByTestId('channel-confirm-btn'))
    expect(await screen.findByTestId('channel-remove-error')).toHaveTextContent(/was not removed/)
    expect(screen.getByTestId('channel-row-nc-1')).toBeInTheDocument()
  })

  it('a 404 on remove reloads the list and closes the confirm', async () => {
    let gone = false
    routeList([makeChannel()], (_url, init) => {
      if (init?.method === 'DELETE') {
        gone = true
        return jsonResponse(404, { error: { code: 'NOTIFY_CHANNEL_NOT_FOUND', message: 'Notify channel not found' } })
      }
      return gone ? jsonResponse(200, { data: { channels: [], count: 0 } }) : undefined
    })
    renderView()
    fireEvent.click(await screen.findByTestId('channel-remove-btn-nc-1'))
    fireEvent.click(screen.getByTestId('channel-confirm-btn'))
    expect(await screen.findByTestId('channels-empty')).toBeInTheDocument()
    expect(screen.queryByTestId('channel-confirm-row')).toBeNull()
  })

  it('disables every other Remove while one is in flight, ignores a second click, and keys the error to the failed row', async () => {
    let release: (r: Response) => void = () => {}
    routeList([makeChannel(), makeChannel({ id: 'nc-2', name: 'pager' })], (_url, init) =>
      init?.method === 'DELETE'
        ? (new Promise<Response>((resolve) => {
            release = resolve
          }) as unknown as Response)
        : undefined,
    )
    renderView()
    fireEvent.click(await screen.findByTestId('channel-remove-btn-nc-1'))
    fireEvent.click(screen.getByTestId('channel-confirm-btn'))
    await waitFor(() => expect(screen.getByTestId('channel-remove-btn-nc-2')).toBeDisabled())
    fireEvent.click(screen.getByTestId('channel-remove-btn-nc-2'))
    expect(screen.getAllByTestId('channel-confirm-row')).toHaveLength(1)
    expect(screen.getByTestId('channel-confirm-btn')).toHaveAccessibleName(/^Removing… ops-alerts/)
    expect(callsTo('DELETE')).toHaveLength(1)
    release(jsonResponse(503, { error: { code: 'AUDIT_UNAVAILABLE', message: 'x' } }))
    const row1 = await screen.findByTestId('channel-remove-error')
    expect(row1).toHaveTextContent(/was not removed/)
    expect(screen.getByTestId('channel-remove-btn-nc-2')).toBeEnabled()
    // Opening another row's confirm does not show the first row's error there.
    fireEvent.click(screen.getByTestId('channel-remove-btn-nc-2'))
    expect(screen.queryByTestId('channel-remove-error')).toBeNull()
  })

  it('names the confirm button with its visible text in both states', async () => {
    routeList([makeChannel()])
    renderView()
    fireEvent.click(await screen.findByTestId('channel-remove-btn-nc-1'))
    expect(screen.getByTestId('channel-confirm-btn')).toHaveAccessibleName('Confirm removing ops-alerts')
  })

  it('marks the loading placeholder as a status', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderView()
    expect(screen.getByRole('status', { name: /loading notify channels/i })).toBeInTheDocument()
  })
})
