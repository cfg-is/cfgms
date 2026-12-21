// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * AutomationGrantsView test suite (Issue #5855, Epic #5421). Real AuthProvider,
 * apiFetch and StepUpModal; only global fetch is stubbed at the network edge.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import AutomationGrantsView from './AutomationGrantsView.tsx'
import { withSessionProbe } from '../test/sessionProbe.ts'

const fetchMock = vi.fn<typeof fetch>()
const grantsUrl = '/api/v1/automation/grants'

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
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  })
}

const future = () => new Date(Date.now() + 30 * 86_400_000).toISOString()
const past = () => new Date(Date.now() - 86_400_000).toISOString()

function makeGrant(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    id: 'grant-abc123',
    tenant_id: 'msp-a',
    name: 'nightly-patching',
    created_by: 'admin',
    created_at: '2026-10-01T00:00:00Z',
    expires_at: future(),
    ...overrides,
  }
}

const CREDENTIAL = 'cfgms_grant_SECRETCREDENTIAL123'

function renderView() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <AutomationGrantsView />
      </AuthProvider>
    </MemoryRouter>,
  )
}

function callsTo(method: string) {
  return fetchMock.mock.calls.filter(([u, init]) => {
    return String(u).startsWith(grantsUrl) && (init?.method ?? 'GET') === method
  })
}

async function createGrant(name = 'nightly-patching', date = '2026-12-01', tenant?: string) {
  fireEvent.change(await screen.findByTestId('grant-name'), { target: { value: name } })
  if (tenant !== undefined) fireEvent.change(screen.getByTestId('grant-tenant'), { target: { value: tenant } })
  fireEvent.change(screen.getByTestId('grant-expiry'), { target: { value: date } })
  fireEvent.click(screen.getByTestId('grant-create-btn'))
}

const created = () => ({ data: { grant: makeGrant(), credential: CREDENTIAL } })

describe('AutomationGrantsView list', () => {
  it('shows each grant with a status from the server fields and never a credential', async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(200, {
        data: {
          grants: [
            makeGrant({ credential: CREDENTIAL }),
            makeGrant({ id: 'grant-old', expires_at: past() }),
            makeGrant({ id: 'grant-rev', revoked_at: '2026-10-02T00:00:00Z', revoked_by: 'admin' }),
          ],
          count: 3,
        },
      }),
    )
    renderView()
    const rows = await screen.findAllByTestId('grant-row')
    expect(rows).toHaveLength(3)
    expect(screen.getAllByTestId('grant-id')[0]).toHaveTextContent('grant-abc123')
    expect(screen.getAllByTestId('grant-name-cell')[0]).toHaveTextContent('nightly-patching')
    expect(screen.getAllByTestId('grant-tenant-cell')[0]).toHaveTextContent('msp-a')
    expect(screen.getAllByTestId('grant-status').map((n) => n.textContent)).toEqual([
      'active',
      'expired',
      'revoked',
    ])
    // Only a grant that is not revoked can be revoked.
    expect(screen.getByTestId('grant-revoke-btn-grant-abc123')).toBeInTheDocument()
    expect(screen.getByTestId('grant-revoke-btn-grant-old')).toBeInTheDocument()
    expect(screen.queryByTestId('grant-revoke-btn-grant-rev')).toBeNull()
    expect(document.body.textContent).not.toContain(CREDENTIAL)
  })

  it('shows No expiry and active for a grant without expires_at, with Revoke; dated grants show the date', async () => {
    const dated = future()
    const noExpiry = makeGrant({ id: 'grant-none' })
    delete (noExpiry as Record<string, unknown>).expires_at
    fetchMock.mockResolvedValue(
      jsonResponse(200, { data: { grants: [noExpiry, makeGrant({ id: 'grant-dated', expires_at: dated })], count: 2 } }),
    )
    renderView()
    await screen.findAllByTestId('grant-row')
    expect(screen.getAllByTestId('grant-expires').map((n) => n.textContent)).toEqual(['No expiry', dated])
    expect(screen.getAllByTestId('grant-status').map((n) => n.textContent)).toEqual(['active', 'active'])
    expect(screen.getByTestId('grant-revoke-btn-grant-none')).toBeInTheDocument()
  })

  it('renders markup in wire values as text only', async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(200, { data: { grants: [makeGrant({ name: '<img src=x onerror=alert(1)>' })], count: 1 } }),
    )
    renderView()
    expect(await screen.findByTestId('grant-name-cell')).toHaveTextContent('<img src=x onerror=alert(1)>')
    expect(document.querySelector('img')).toBeNull()
  })

  it('shows the empty state and an error card on failure', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { data: { grants: [], count: 0 } }))
    renderView()
    expect(await screen.findByTestId('grants-empty')).toBeInTheDocument()
    cleanup()
    fetchMock.mockResolvedValueOnce(jsonResponse(500))
    renderView()
    expect(await screen.findByText(/couldn't load automation grants/i)).toBeInTheDocument()
  })
})

describe('AutomationGrantsView create', () => {
  it('shows the no-expiry hint, an optional label and a date input without max', async () => {
    fetchMock.mockResolvedValue(jsonResponse(200, { data: { grants: [], count: 0 } }))
    renderView()
    expect(await screen.findByTestId('grant-expiry-hint')).toHaveTextContent(
      'Leave empty for no expiry. The grant then lasts until it is revoked.',
    )
    expect(screen.getByText('Expires (optional, 00:00 UTC on this date)')).toBeInTheDocument()
    expect(screen.getByTestId('grant-expiry')).not.toHaveAttribute('max')
    expect(screen.queryByTestId('grant-expiry-cap')).toBeNull()
    expect(document.body.textContent).not.toMatch(/90 days|at most/)
  })

  it('an empty date creates a grant with no expiry and shows the credential', async () => {
    fetchMock.mockImplementation((_url, init) =>
      Promise.resolve(
        init?.method === 'POST' ? jsonResponse(201, created()) : jsonResponse(200, { data: { grants: [] } }),
      ),
    )
    renderView()
    await createGrant('nightly-patching', '')
    expect(await screen.findByTestId('grant-credential-value')).toHaveProperty('value', CREDENTIAL)
    const body = JSON.parse(String(callsTo('POST')[0]?.[1]?.body)) as Record<string, unknown>
    expect(body).toEqual({ name: 'nightly-patching' })
    expect('expires_at' in body).toBe(false)
    expect(screen.queryByTestId('grant-create-error')).toBeNull()
  })

  it('a half-typed date the browser reports as bad input is refused and creates nothing', async () => {
    fetchMock.mockImplementation((_url, init) =>
      Promise.resolve(
        init?.method === 'POST' ? jsonResponse(201, created()) : jsonResponse(200, { data: { grants: [] } }),
      ),
    )
    renderView()
    const input = await screen.findByTestId('grant-expiry')
    // jsdom never sets badInput for a date input; this stands in for the browser's own state.
    Object.defineProperty(input, 'validity', { configurable: true, value: { badInput: true } })
    await createGrant('nightly-patching', '')
    expect(await screen.findByTestId('grant-create-error')).toHaveTextContent('Expiry date is not valid')
    expect(callsTo('POST')).toHaveLength(0)
    expect(screen.queryByTestId('grant-credential-panel')).toBeNull()
  })

  it('accepts and sends an end date more than 90 days ahead', async () => {
    fetchMock.mockImplementation((_url, init) =>
      Promise.resolve(
        init?.method === 'POST' ? jsonResponse(201, created()) : jsonResponse(200, { data: { grants: [] } }),
      ),
    )
    renderView()
    const date = new Date(Date.now() + 2 * 365 * 86_400_000).toISOString().slice(0, 10)
    await createGrant('nightly-patching', date)
    await screen.findByTestId('grant-credential-value')
    expect(JSON.parse(String(callsTo('POST')[0]?.[1]?.body))).toEqual({
      name: 'nightly-patching',
      expires_at: `${date}T00:00:00.000Z`,
    })
  })

  it('create shows the credential once and clears it from the DOM and state on close', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    vi.stubGlobal('navigator', { clipboard: { writeText } })
    let made = false
    fetchMock.mockImplementation((_url, init) => {
      if (init?.method === 'POST') {
        made = true
        return Promise.resolve(jsonResponse(201, created()))
      }
      return Promise.resolve(jsonResponse(200, { data: { grants: made ? [makeGrant()] : [], count: 0 } }))
    })
    renderView()
    await createGrant()

    const field = (await screen.findByTestId('grant-credential-value')) as HTMLInputElement
    expect(field.value).toBe(CREDENTIAL)
    expect(field.readOnly).toBe(true)

    const init = callsTo('POST')[0]?.[1]
    expect(JSON.parse(String(init?.body))).toEqual({ name: 'nightly-patching', expires_at: '2026-12-01T00:00:00.000Z' })

    fireEvent.click(screen.getByTestId('grant-copy-btn'))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(CREDENTIAL))

    // The refreshed list never carries the credential.
    await screen.findByTestId('grant-row')
    expect(screen.getAllByDisplayValue(CREDENTIAL)).toHaveLength(1)

    fireEvent.click(screen.getByTestId('grant-credential-close-btn'))
    expect(screen.queryByTestId('grant-credential-panel')).toBeNull()
    expect(document.body.textContent).not.toContain(CREDENTIAL)
    expect(screen.queryByDisplayValue(CREDENTIAL)).toBeNull()
    expect(JSON.stringify({ ...localStorage })).not.toContain(CREDENTIAL)
    expect(JSON.stringify({ ...sessionStorage })).not.toContain(CREDENTIAL)
    expect(window.location.href).not.toContain(CREDENTIAL)
  })

  it('sends the tenant the admin entered', async () => {
    fetchMock.mockImplementation((_url, init) =>
      Promise.resolve(
        init?.method === 'POST' ? jsonResponse(201, created()) : jsonResponse(200, { data: { grants: [] } }),
      ),
    )
    renderView()
    await createGrant('g', '2026-12-01', ' client-1 ')
    await screen.findByTestId('grant-credential-value')
    expect(JSON.parse(String(callsTo('POST')[0]?.[1]?.body)).tenant_id).toBe('client-1')
  })

  it('shows the server error verbatim and no credential panel', async () => {
    fetchMock.mockImplementation((_url, init) =>
      Promise.resolve(
        init?.method === 'POST'
          ? jsonResponse(400, { error: { message: 'expiry must be in the future' } })
          : jsonResponse(200, { data: { grants: [] } }),
      ),
    )
    renderView()
    await createGrant()
    expect(await screen.findByTestId('grant-create-error')).toHaveTextContent(/must be in the future/)
    expect(screen.queryByTestId('grant-credential-panel')).toBeNull()
  })

  it('requires a name before sending', async () => {
    fetchMock.mockResolvedValue(jsonResponse(200, { data: { grants: [] } }))
    renderView()
    await createGrant('  ')
    expect(await screen.findByTestId('grant-create-error')).toHaveTextContent(/name is required/i)
    expect(callsTo('POST')).toHaveLength(0)
  })

  it('a 401 step_up_required runs the presence modal and retries with the tap token', async () => {
    const cred = {
      id: 'cred-id-b64u',
      type: 'public-key',
      rawId: new TextEncoder().encode('cred-id-b64u').buffer,
      response: {
        clientDataJSON: new TextEncoder().encode('{"type":"webauthn.get"}').buffer,
        authenticatorData: new TextEncoder().encode('ad').buffer,
        signature: new TextEncoder().encode('sig').buffer,
        userHandle: null,
      },
      getClientExtensionResults: () => ({}),
      authenticatorAttachment: null,
      toJSON: () => ({}),
    }
    vi.stubGlobal('navigator', { credentials: { get: vi.fn().mockResolvedValue(cred) } })
    const envelope = (data: unknown) => ({ data, timestamp: new Date().toISOString() })
    fetchMock.mockImplementation((url, init) => {
      const u = String(url)
      if (u.includes('presence/begin')) {
        return Promise.resolve(
          jsonResponse(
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
      }
      if (u.includes('presence/finish')) {
        return Promise.resolve(jsonResponse(200, envelope({ presence_token: 'tap-token-1', expires_in: 30 })))
      }
      if (init?.method === 'POST') {
        if (new Headers(init.headers).get('X-Presence-Token') !== 'tap-token-1') {
          return Promise.resolve(
            jsonResponse(
              401,
              { error: 'step_up_required', required_assurance: 'strong', presence_required: true },
              {
                'WWW-Authenticate':
                  'CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="automation-grant:create"',
              },
            ),
          )
        }
        return Promise.resolve(jsonResponse(201, created()))
      }
      return Promise.resolve(jsonResponse(200, { data: { grants: [] } }))
    })

    renderView()
    await createGrant()
    await waitFor(() => expect(screen.getByTestId('step-up-overlay')).toBeInTheDocument())
    expect(callsTo('POST')).toHaveLength(1)
    // Nothing is created until the admin taps.
    expect(screen.queryByTestId('grant-credential-panel')).toBeNull()
    fireEvent.click(await screen.findByTestId('step-up-verify-btn'))

    expect(await screen.findByTestId('grant-credential-value')).toHaveProperty('value', CREDENTIAL)
    const posts = callsTo('POST')
    expect(posts).toHaveLength(2)
    expect(new Headers(posts[1]?.[1]?.headers).get('X-Presence-Token')).toBe('tap-token-1')
  })

  it('a cancelled presence tap creates nothing and shows no credential', async () => {
    fetchMock.mockImplementation((_url, init) =>
      Promise.resolve(
        init?.method === 'POST'
          ? jsonResponse(
              401,
              { error: 'step_up_required', required_assurance: 'strong', presence_required: true },
              { 'WWW-Authenticate': 'CFGMS-StepUp realm="cfgms", required="strong", presence="required"' },
            )
          : jsonResponse(200, { data: { grants: [] } }),
      ),
    )
    renderView()
    await createGrant()
    await waitFor(() => expect(screen.getByTestId('step-up-overlay')).toBeInTheDocument())
    fireEvent.click(await screen.findByTestId('step-up-cancel-btn'))
    expect(await screen.findByTestId('grant-create-error')).toBeInTheDocument()
    expect(callsTo('POST')).toHaveLength(1)
    expect(screen.queryByTestId('grant-credential-panel')).toBeNull()
  })
})

describe('AutomationGrantsView revoke', () => {
  it('requires the inline confirm before sending and updates the row afterwards', async () => {
    let revoked = false
    fetchMock.mockImplementation((_url, init) => {
      if (init?.method === 'DELETE') {
        revoked = true
        return Promise.resolve(jsonResponse(200, { data: { grant: makeGrant(), runs_ended: 0 } }))
      }
      return Promise.resolve(
        jsonResponse(200, {
          data: { grants: [makeGrant(revoked ? { revoked_at: '2026-11-09T00:00:00Z' } : {})], count: 1 },
        }),
      )
    })
    renderView()
    fireEvent.click(await screen.findByTestId('grant-revoke-btn-grant-abc123'))
    expect(screen.getByTestId('grant-confirm-row')).toBeInTheDocument()
    expect(callsTo('DELETE')).toHaveLength(0)

    // Cancel sends nothing and restores the button.
    fireEvent.click(screen.getByTestId('grant-cancel-btn'))
    expect(screen.queryByTestId('grant-confirm-row')).toBeNull()
    expect(callsTo('DELETE')).toHaveLength(0)

    fireEvent.click(screen.getByTestId('grant-revoke-btn-grant-abc123'))
    fireEvent.click(screen.getByTestId('grant-confirm-btn'))
    await waitFor(() => expect(callsTo('DELETE')).toHaveLength(1))
    expect(String(callsTo('DELETE')[0]?.[0])).toBe('/api/v1/automation/grants/grant-abc123')
    await waitFor(() => expect(screen.getByTestId('grant-status')).toHaveTextContent('revoked'))
    expect(screen.queryByTestId('grant-revoke-btn-grant-abc123')).toBeNull()
    expect(screen.queryByTestId('grant-confirm-row')).toBeNull()
  })

  it('shows the server error when revoke fails and keeps the row active', async () => {
    fetchMock.mockImplementation((_url, init) =>
      Promise.resolve(
        init?.method === 'DELETE'
          ? jsonResponse(503, { error: { message: 'Audit trail unavailable; grant not revoked' } })
          : jsonResponse(200, { data: { grants: [makeGrant()], count: 1 } }),
      ),
    )
    renderView()
    fireEvent.click(await screen.findByTestId('grant-revoke-btn-grant-abc123'))
    fireEvent.click(screen.getByTestId('grant-confirm-btn'))
    expect(await screen.findByTestId('grant-revoke-error')).toHaveTextContent('grant not revoked')
    expect(screen.getByTestId('grant-status')).toHaveTextContent('active')
  })
})

describe('AutomationGrantsView tenant-scoped account presence tap (Epic #6576)', () => {
  const TENANT_PRINCIPAL = { username: 'msp-admin', tenant_id: 'msp-a', root_scope: false }
  const challenge = () =>
    jsonResponse(
      401,
      { error: 'step_up_required', required_assurance: 'strong', presence_required: true },
      {
        'WWW-Authenticate':
          'CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="automation-grant:create"',
      },
    )

  function stubTenantFetch(onGatedPost: (init: RequestInit) => Response) {
    const cred = {
      id: 'cred-id-b64u',
      type: 'public-key',
      rawId: new TextEncoder().encode('cred-id-b64u').buffer,
      response: {
        clientDataJSON: new TextEncoder().encode('{"type":"webauthn.get"}').buffer,
        authenticatorData: new TextEncoder().encode('ad').buffer,
        signature: new TextEncoder().encode('sig').buffer,
        userHandle: null,
      },
      getClientExtensionResults: () => ({}),
      authenticatorAttachment: null,
      toJSON: () => ({}),
    }
    vi.stubGlobal('navigator', { credentials: { get: vi.fn().mockResolvedValue(cred) } })
    const envelope = (data: unknown) => ({ data, timestamp: new Date().toISOString() })
    fetchMock.mockImplementation((url, init) => {
      const u = String(url)
      if (u.includes('presence/begin')) {
        return Promise.resolve(
          jsonResponse(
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
      }
      if (u.includes('presence/finish')) {
        return Promise.resolve(jsonResponse(200, envelope({ presence_token: 'tap-token-1', expires_in: 30 })))
      }
      if (u === grantsUrl && init?.method === 'POST') {
        if (new Headers(init.headers).get('X-Presence-Token') !== 'tap-token-1') return Promise.resolve(challenge())
        return Promise.resolve(onGatedPost(init))
      }
      return Promise.resolve(jsonResponse(200, { data: { grants: [] } }))
    })
    vi.stubGlobal('fetch', withSessionProbe(fetchMock, TENANT_PRINCIPAL))
  }

  async function sha256Hex(text: string): Promise<string> {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
  }

  it('creating a grant in msp-a binds the exact request, taps and retries with the presence token', async () => {
    stubTenantFetch(() => jsonResponse(201, created()))
    renderView()
    await createGrant()
    await waitFor(() => expect(screen.getByTestId('step-up-overlay')).toBeInTheDocument())
    expect(screen.queryByTestId('grant-credential-panel')).toBeNull()
    fireEvent.click(await screen.findByTestId('step-up-verify-btn'))

    expect(await screen.findByTestId('grant-credential-value')).toHaveProperty('value', CREDENTIAL)
    const posts = callsTo('POST').filter(([u]) => String(u) === grantsUrl)
    expect(posts).toHaveLength(2)
    expect(new Headers(posts[0]?.[1]?.headers).get('X-Presence-Token')).toBeNull()
    expect(new Headers(posts[1]?.[1]?.headers).get('X-Presence-Token')).toBe('tap-token-1')
    const sentBody = String(posts[0]?.[1]?.body)
    // The form defaults the tenant to the principal's own tenant.
    expect(JSON.parse(sentBody).tenant_id).toBe('msp-a')

    const begin = fetchMock.mock.calls.filter(([u]) => String(u).includes('presence/begin'))
    expect(begin).toHaveLength(1)
    expect(JSON.parse(String(begin[0]?.[1]?.body))).toMatchObject({
      method: 'POST',
      path: grantsUrl,
      body_hash: await sha256Hex(sentBody),
      permission_id: 'automation-grant:create',
    })
  })

  it('a 403 INSUFFICIENT_PERMISSIONS after the tap shows the error and no credential', async () => {
    stubTenantFetch(() =>
      jsonResponse(403, { error: { code: 'INSUFFICIENT_PERMISSIONS', message: 'permission automation-grant:create is required' } }),
    )
    renderView()
    await createGrant()
    fireEvent.click(await screen.findByTestId('step-up-verify-btn'))

    expect(await screen.findByTestId('grant-create-error')).toBeInTheDocument()
    expect(screen.queryByTestId('grant-credential-panel')).toBeNull()
    expect(callsTo('POST').filter(([u]) => String(u) === grantsUrl)).toHaveLength(2)
  })
})
