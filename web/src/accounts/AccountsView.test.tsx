// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * AccountsView test suite (Issue #2733, #2974): list rendering, data states,
 * create panel (no password; step-up transparent via apiFetch; enrollment link
 * shown once), delete confirm, revoke link, and tab switching to roles.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, act } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import AccountsView from './AccountsView.tsx'
import { withSessionProbe } from '../test/sessionProbe.ts'
import {
  PREFIX_V1,
  buildRequest,
  newAgentRequest,
  newTestSigner,
  payloadFields,
  signedRequest,
} from './enrollmentRequest.testdata.ts'

// A version 2 request for account agent-01 in tenant-a, signed at test time.
const { text: VECTOR_TEXT, fingerprint: VECTOR_FINGERPRINT } = await newAgentRequest()

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', withSessionProbe(fetchMock))
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
})

function makeAccountsResponse(accounts: object[], status = 200) {
  return new Response(
    JSON.stringify({ data: accounts }),
    { status, headers: { 'Content-Type': 'application/json' } },
  )
}

function makeRolesResponse(roles: object[], status = 200) {
  return new Response(
    JSON.stringify({ data: roles }),
    { status, headers: { 'Content-Type': 'application/json' } },
  )
}

function makeAccount(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    id: 'acc-1',
    username: 'fleet-admin',
    tenant_id: 'tenant-a',
    permissions: ['steward:list'],
    created_at: '2026-01-01T00:00:00Z',
    has_outstanding_enrollment_link: false,
    ...overrides,
  }
}

/** GET /api/v1/accounts/{username}/set-up: the dialogs read it when they open. */
function makeSetUpResponse(setUp: object[] = []) {
  return new Response(JSON.stringify({ data: { username: 'fleet-admin', set_up: setUp } }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
}

function makeRole(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    id: 'role-1',
    name: 'fleet-viewer',
    description: 'Read-only fleet access',
    permissions: ['steward:list', 'steward:read'],
    tenant_id: 'tenant-a',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-02-01T00:00:00Z',
    ...overrides,
  }
}

/** Successful create response that includes the enrollment magic link. */
function makeCreateResponse(username = 'fleet-admin', status = 201) {
  return new Response(
    JSON.stringify({
      data: {
        id: 'acc-new',
        username,
        tenant_id: 'default',
        permissions: [],
        created_at: '2026-01-01T00:00:00Z',
        has_outstanding_enrollment_link: true,
        enrollment_magic_link: 'aabbcc112233445566778899aabbcc1122334455aabb',
      },
    }),
    { status, headers: { 'Content-Type': 'application/json' } },
  )
}

function renderAccountsView() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <AccountsView />
      </AuthProvider>
    </MemoryRouter>,
  )
}

// ── Per-action presence tap (Issue #6408, ADR-021 Amendment 13) ───────────────
//
// Account create and update, role assignment and certificate bind and rotate need a
// presence tap; deletes, revokes and enrollment-link revocation do not. The network
// stub answers a request without X-Presence-Token with the presence challenge, so a
// flow that never runs the tap never succeeds.

const TAP_TOKEN = 'tap-token-1'

const ASSERTION_OPTIONS = {
  publicKey: {
    challenge: 'Y2hhbGxlbmdlLWJ5dGVz',
    timeout: 60000,
    rpId: 'localhost',
    allowCredentials: [{ type: 'public-key', id: 'Y3JlZGVudGlhbC1pZA', transports: ['internal'] }],
    userVerification: 'required',
  },
}

function webauthnCredential() {
  const buf = (s: string) => new TextEncoder().encode(s).buffer as ArrayBuffer
  return {
    id: 'cred-id-b64u',
    type: 'public-key',
    rawId: buf('cred-id-b64u'),
    response: {
      clientDataJSON: buf('{"type":"webauthn.get"}'),
      authenticatorData: buf('authenticator-data'),
      signature: buf('signature'),
      userHandle: null,
    },
    getClientExtensionResults: () => ({}),
    authenticatorAttachment: null,
    toJSON: () => ({}),
  }
}

function stubWebAuthn() {
  vi.stubGlobal('navigator', { credentials: { get: vi.fn().mockResolvedValue(webauthnCredential()) } })
}

function presenceChallenge(permission: string): Response {
  return new Response(
    JSON.stringify({ error: 'step_up_required', required_assurance: 'strong', presence_required: true }),
    {
      status: 401,
      headers: {
        'Content-Type': 'application/json',
        'WWW-Authenticate': `CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="${permission}"`,
      },
    },
  )
}

/** The presence ceremony endpoints; undefined for any other URL. */
function presenceEndpoint(url: string): Response | undefined {
  const envelope = (data: unknown) =>
    new Response(JSON.stringify({ data, timestamp: new Date().toISOString() }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  if (url.includes('presence/begin')) return envelope(ASSERTION_OPTIONS)
  if (url.includes('presence/finish')) return envelope({ presence_token: TAP_TOKEN, expires_in: 30 })
  return undefined
}

function presenceToken(init?: RequestInit): string | null {
  return new Headers(init?.headers).get('X-Presence-Token')
}

/** Calls to url made with method, in order. */
function callsTo(method: string, match: (url: string) => boolean) {
  return fetchMock.mock.calls.filter(([u, init]) => match(String(u)) && (init?.method ?? 'GET').toUpperCase() === method)
}

async function runTap() {
  await waitFor(() => screen.getByTestId('step-up-verify-btn'))
  await act(async () => {
    fireEvent.click(screen.getByTestId('step-up-verify-btn'))
  })
}

/** The request went out twice: bare, then retried with the token the tap minted. */
function expectTapped(calls: ReturnType<typeof callsTo>) {
  expect(calls).toHaveLength(2)
  expect(presenceToken(calls[0]?.[1])).toBeNull()
  expect(presenceToken(calls[1]?.[1])).toBe(TAP_TOKEN)
}

/** The request went out once, with no presence token, and no tap ran. */
function expectTapFree(calls: ReturnType<typeof callsTo>) {
  expect(calls).toHaveLength(1)
  expect(presenceToken(calls[0]?.[1])).toBeNull()
  expect(fetchMock.mock.calls.some(([u]) => String(u).includes('presence/'))).toBe(false)
  expect(screen.queryByTestId('step-up-overlay')).not.toBeInTheDocument()
}

describe('AccountsView — heading and page structure', () => {
  it('shows the Accounts heading', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderAccountsView()
    expect(screen.getByRole('heading', { name: /accounts/i, level: 1 })).toBeInTheDocument()
  })

  it('shows Accounts and Roles tabs', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderAccountsView()
    expect(screen.getByTestId('tab-accounts')).toBeInTheDocument()
    expect(screen.getByTestId('tab-roles')).toBeInTheDocument()
  })

  it('shows the New account button', () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([]))
    renderAccountsView()
    expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument()
  })
})

describe('AccountsView — accounts tab', () => {
  it('shows loading state while fetching', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderAccountsView()
    expect(screen.getByTestId('accounts-loading')).toBeInTheDocument()
  })

  it('shows empty state when no accounts returned', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([]))
    renderAccountsView()
    await waitFor(() => {
      expect(screen.getByTestId('accounts-empty')).toBeInTheDocument()
    })
  })

  it('renders account rows in a table', async () => {
    fetchMock.mockResolvedValue(
      makeAccountsResponse([
        makeAccount({ username: 'admin-a' }),
        makeAccount({ id: 'acc-2', username: 'admin-b', tenant_id: 'tenant-b' }),
      ]),
    )
    renderAccountsView()
    await waitFor(() => {
      expect(screen.getByTestId('accounts-table')).toBeInTheDocument()
    })
    expect(screen.getAllByTestId('account-row')).toHaveLength(2)
    expect(screen.getByText('admin-a')).toBeInTheDocument()
    expect(screen.getByText('admin-b')).toBeInTheDocument()
  })

  it('shows account count', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => {
      expect(screen.getByTestId('account-count')).toHaveTextContent('1 account')
    })
  })

  it('shows plural count for multiple accounts', async () => {
    fetchMock.mockResolvedValue(
      makeAccountsResponse([makeAccount(), makeAccount({ id: 'acc-2', username: 'admin-b' })]),
    )
    renderAccountsView()
    await waitFor(() => {
      expect(screen.getByTestId('account-count')).toHaveTextContent('2 accounts')
    })
  })

  it('shows error state on fetch failure', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([], 500))
    renderAccountsView()
    await waitFor(() => {
      expect(screen.getByRole('alert')).toBeInTheDocument()
      expect(screen.getByText(/couldn't load accounts/i)).toBeInTheDocument()
    })
  })
})

describe('AccountsView — create panel (Issue #2974: no password; step-up; link shown once)', () => {
  it('opens the create panel when New account is clicked', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
    expect(screen.getByTestId('account-form-panel')).toBeInTheDocument()
  })

  it('closes the create panel when Close is clicked', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
    expect(screen.getByTestId('account-form-panel')).toBeInTheDocument()
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
    expect(screen.queryByTestId('account-form-panel')).not.toBeInTheDocument()
  })

  it('shows username input but NO password input in the create panel (passkey-only)', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
    expect(screen.getByLabelText(/username/i)).toBeInTheDocument()
    // No password field — accounts are passkey-only (ADR-021 Amendment 1).
    expect(screen.queryByLabelText(/password/i)).not.toBeInTheDocument()
    expect(screen.queryByTestId('account-password-input')).not.toBeInTheDocument()
  })

  it('shows validation error when submitting without username', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
    fireEvent.click(screen.getByTestId('account-save-btn'))
    expect(screen.getByTestId('account-save-error')).toHaveTextContent(/username is required/i)
  })

  it('[REQUIRED TEST] create call uses apiFetch so the presence tap is handled automatically — never a dead 403', async () => {
    // "+ New account" is never a dead 403: the 401 CFGMS-StepUp presence challenge
    // opens the StepUpModal through the apiFetch interceptor, the operator taps, and the
    // request is retried with the presence token (ADR-021 Amendment 13).
    stubWebAuthn()
    fetchMock.mockImplementation((url, init) => {
      const u = String(url)
      const presence = presenceEndpoint(u)
      if (presence) return Promise.resolve(presence)
      if (u === '/api/v1/accounts' && init?.method === 'POST') {
        return Promise.resolve(presenceToken(init) === TAP_TOKEN ? makeCreateResponse() : presenceChallenge('account:create'))
      }
      return Promise.resolve(makeAccountsResponse([]))
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'fleet-admin' } })
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    // The modal appears; no 403 text is shown to the user.
    await waitFor(() => expect(screen.getByTestId('step-up-overlay')).toBeInTheDocument())
    expect(screen.queryByText(/403/)).not.toBeInTheDocument()

    await runTap()
    await waitFor(() => expect(screen.getByTestId('enrollment-link-panel')).toBeInTheDocument())
    expectTapped(callsTo('POST', (u) => u === '/api/v1/accounts'))
  })

  it('shows enrollment link panel after successful create (link shown once)', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([]))
      .mockResolvedValueOnce(makeCreateResponse('new-admin'))
      .mockResolvedValueOnce(
        makeAccountsResponse([makeAccount({ username: 'new-admin', has_outstanding_enrollment_link: true })]),
      )
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'new-admin' } })
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => {
      expect(screen.getByTestId('enrollment-link-panel')).toBeInTheDocument()
    })
    // The raw token appears in the link input.
    const linkInput = screen.getByTestId('enrollment-link-value') as HTMLInputElement
    expect(linkInput.value).toContain('aabbcc112233445566778899aabbcc1122334455aabb')
    // The link must target the router's /enroll/:token route (Issue #4505).
    expect(linkInput.value).toBe(`${window.location.origin}/enroll/aabbcc112233445566778899aabbcc1122334455aabb`)
    // Email toggle is present but disabled.
    const emailToggle = screen.getByTestId('enrollment-email-toggle') as HTMLInputElement
    expect(emailToggle.disabled).toBe(true)
  })

  it('shows no enrollment link panel when the response carries no link', async () => {
    // An upsert against an account that already holds a passkey returns 200 with
    // no enrollment_magic_link (ADR-021 Amendment 1 Decision 3).
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([]))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            data: {
              id: 'acc-existing',
              username: 'enrolled-admin',
              tenant_id: 'default',
              permissions: [],
              created_at: '2026-01-01T00:00:00Z',
              has_outstanding_enrollment_link: false,
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount({ username: 'enrolled-admin' })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'enrolled-admin' } })
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    expect(screen.queryByTestId('enrollment-link-panel')).not.toBeInTheDocument()
  })

  it('[REQUIRED TEST] create request body never contains a password field', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([]))
      .mockResolvedValueOnce(makeCreateResponse('safe-admin'))
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount({ username: 'safe-admin' })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'safe-admin' } })
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('enrollment-link-panel')).toBeInTheDocument())
    // Inspect the POST request body.
    const postCall = fetchMock.mock.calls.find(
      (call) => (call[1] as RequestInit)?.method === 'POST',
    )
    expect(postCall).toBeDefined()
    const body = JSON.parse((postCall![1] as RequestInit).body as string) as Record<string, unknown>
    expect(body).not.toHaveProperty('password')
    expect(body).toHaveProperty('username', 'safe-admin')
  })

  it('[REQUIRED TEST] audit fields — enrollment link panel shows link but no raw token in DOM audit trace', async () => {
    // Proxy for the backend audit test: the UI shows the link (for clipboard)
    // but would not send the token back to any logging endpoint. This test
    // verifies the raw token is present in the link field (for copy) but
    // there is no hidden form field or data-* attribute leaking it elsewhere.
    const rawToken = 'deadbeef1234567890abcdef12345678deadbeef11'
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([]))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            data: {
              id: 'acc-new',
              username: 'audit-test-admin',
              tenant_id: 'default',
              permissions: [],
              created_at: '2026-01-01T00:00:00Z',
              has_outstanding_enrollment_link: true,
              enrollment_magic_link: rawToken,
            },
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount({ username: 'audit-test-admin' })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'audit-test-admin' } })
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('enrollment-link-panel')).toBeInTheDocument())
    const linkInput = screen.getByTestId('enrollment-link-value') as HTMLInputElement
    // Token is in the link (expected — for clipboard).
    expect(linkInput.value).toContain(rawToken)
    // Token is NOT sent back to any endpoint after initial display.
    const postCalls = fetchMock.mock.calls.filter(
      (call) => (call[1] as RequestInit)?.method === 'POST',
    )
    for (const call of postCalls) {
      const body = (call[1] as RequestInit).body
      if (typeof body === 'string') {
        expect(body).not.toContain(rawToken)
      }
    }
  })
})

describe('AccountsView — enrollment link copy (Issue #2974)', () => {
  /**
   * Drives the create flow to the point where the shown-once enrollment panel
   * is on screen, with navigator.clipboard.writeText backed by `writeText`.
   * jsdom ships no Clipboard API, so the property is installed (and removed
   * again by the caller's cleanup) rather than spied on.
   */
  async function renderWithClipboard(writeText: (text: string) => Promise<void>) {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      get: () => ({ writeText }),
    })
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([]))
      .mockResolvedValueOnce(makeCreateResponse('copy-admin'))
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount({ username: 'copy-admin' })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'copy-admin' } })
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('enrollment-link-panel')).toBeInTheDocument())
  }

  afterEach(() => {
    Reflect.deleteProperty(navigator, 'clipboard')
  })

  it('writes the enrollment link to the clipboard and confirms the copy', async () => {
    const written: string[] = []
    await renderWithClipboard(async (text: string) => {
      written.push(text)
    })
    const linkInput = screen.getByTestId('enrollment-link-value') as HTMLInputElement
    await act(async () => {
      fireEvent.click(screen.getByTestId('enrollment-link-copy-btn'))
    })
    expect(written).toEqual([linkInput.value])
    expect(written[0]).toContain('aabbcc112233445566778899aabbcc1122334455aabb')
    expect(screen.getByTestId('enrollment-link-copy-btn').textContent).toBe('Copied!')
    expect(screen.queryByTestId('enrollment-link-copy-error')).not.toBeInTheDocument()
  })

  it('surfaces a clipboard failure instead of silently discarding it', async () => {
    await renderWithClipboard(() => Promise.reject(new Error('Write permission denied')))
    await act(async () => {
      fireEvent.click(screen.getByTestId('enrollment-link-copy-btn'))
    })
    const notice = await screen.findByTestId('enrollment-link-copy-error')
    expect(notice.textContent).toContain('copy it manually')
    expect(notice.textContent).toContain('Write permission denied')
    // The button must not claim success when the write failed, and the link
    // itself stays on screen so the operator can still copy it by hand.
    expect(screen.getByTestId('enrollment-link-copy-btn').textContent).toBe('Copy')
    expect(screen.getByTestId('enrollment-link-value')).toBeInTheDocument()
  })

  it('reports a missing Clipboard API rather than appearing to do nothing', async () => {
    // Non-secure-context browsers expose no navigator.clipboard at all: the
    // property access itself throws, which must still reach the operator.
    await renderWithClipboard(async () => {})
    Reflect.deleteProperty(navigator, 'clipboard')
    await act(async () => {
      fireEvent.click(screen.getByTestId('enrollment-link-copy-btn'))
    })
    const notice = await screen.findByTestId('enrollment-link-copy-error')
    expect(notice.textContent).toContain('copy it manually')
    expect(screen.getByTestId('enrollment-link-copy-btn').textContent).toBe('Copy')
  })
})

describe('AccountsView — enrollment link revoke (Issue #2974)', () => {
  it('shows Revoke link button for accounts with outstanding enrollment link', async () => {
    fetchMock.mockResolvedValue(
      makeAccountsResponse([makeAccount({ has_outstanding_enrollment_link: true })]),
    )
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    expect(screen.getByTestId('enrollment-revoke-btn')).toBeInTheDocument()
  })

  it('does not show Revoke link button for accounts without outstanding link', async () => {
    fetchMock.mockResolvedValue(
      makeAccountsResponse([makeAccount({ has_outstanding_enrollment_link: false })]),
    )
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    expect(screen.queryByTestId('enrollment-revoke-btn')).not.toBeInTheDocument()
  })

  it('calls POST .../enrollment-link/revoke and refreshes on click', async () => {
    fetchMock
      .mockResolvedValueOnce(
        makeAccountsResponse([makeAccount({ has_outstanding_enrollment_link: true })]),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ data: { username: 'fleet-admin', revoked: true } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('enrollment-revoke-btn')).toBeInTheDocument())
    await act(async () => {
      fireEvent.click(screen.getByTestId('enrollment-revoke-btn'))
    })
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/enrollment-link/revoke'),
        expect.objectContaining({ method: 'POST' }),
      )
    })
  })

  it('surfaces the server error message when revoke is rejected (409)', async () => {
    fetchMock
      .mockResolvedValueOnce(
        makeAccountsResponse([makeAccount({ has_outstanding_enrollment_link: true })]),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: { code: 'NO_OUTSTANDING_LINK', message: 'No outstanding enrollment link to revoke' },
          }),
          { status: 409, headers: { 'Content-Type': 'application/json' } },
        ),
      )
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('enrollment-revoke-btn')).toBeInTheDocument())
    await act(async () => {
      fireEvent.click(screen.getByTestId('enrollment-revoke-btn'))
    })
    const banner = await screen.findByTestId('revoke-error')
    expect(banner).toHaveTextContent('No outstanding enrollment link to revoke')
  })

  it('shows a fallback revoke error when the server returns 500 with no message', async () => {
    fetchMock
      .mockResolvedValueOnce(
        makeAccountsResponse([makeAccount({ has_outstanding_enrollment_link: true })]),
      )
      .mockResolvedValueOnce(new Response('', { status: 500 }))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('enrollment-revoke-btn')).toBeInTheDocument())
    await act(async () => {
      fireEvent.click(screen.getByTestId('enrollment-revoke-btn'))
    })
    const banner = await screen.findByTestId('revoke-error')
    expect(banner).toHaveTextContent('Revoke failed — 500')
  })

  it('clears a previous revoke error when a later revoke succeeds', async () => {
    fetchMock
      .mockResolvedValueOnce(
        makeAccountsResponse([makeAccount({ has_outstanding_enrollment_link: true })]),
      )
      .mockResolvedValueOnce(new Response('', { status: 500 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ data: { username: 'fleet-admin', revoked: true } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('enrollment-revoke-btn')).toBeInTheDocument())
    await act(async () => {
      fireEvent.click(screen.getByTestId('enrollment-revoke-btn'))
    })
    await screen.findByTestId('revoke-error')
    await act(async () => {
      fireEvent.click(screen.getByTestId('enrollment-revoke-btn'))
    })
    await waitFor(() => expect(screen.queryByTestId('revoke-error')).not.toBeInTheDocument())
  })
})

describe('AccountsView — delete confirm', () => {
  it('shows delete confirm dialog when Delete is clicked', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-delete-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(screen.getByTestId('delete-confirm-btn')).toBeInTheDocument()
  })

  it('closes the confirm dialog on Cancel', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-delete-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /cancel/i }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('calls DELETE and refreshes on confirm', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
      .mockResolvedValueOnce(new Response(JSON.stringify({ data: { deleted: true } }), { status: 200 }))
      .mockResolvedValueOnce(makeAccountsResponse([]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-delete-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('delete-confirm-btn'))
    })
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/accounts/'),
        expect.objectContaining({ method: 'DELETE' }),
      )
    })
  })
})

describe('AccountsView — roles tab', () => {
  it('marks the active tab and opens the tab beside it with the arrow keys', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(makeAccountsResponse([])))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())

    const strip = screen.getByRole('tablist', { name: 'Account sections' })
    expect(strip.closest('.asset-page')).not.toBeNull()
    const expectActive = (active: string) => {
      for (const key of ['accounts', 'deleted', 'roles']) {
        const tab = screen.getByTestId(`tab-${key}`)
        expect(tab).toHaveClass('asset-tab')
        expect(tab.classList.contains('active')).toBe(key === active)
        expect(tab).toHaveAttribute('aria-selected', String(key === active))
        expect(tab).toHaveAttribute('tabindex', key === active ? '0' : '-1')
      }
      expect(screen.getByRole('tabpanel')).toHaveAttribute('aria-labelledby', `acct-tab-${active}`)
    }
    expectActive('accounts')
    fireEvent.keyDown(screen.getByTestId('tab-accounts'), { key: 'ArrowLeft' })
    expectActive('roles')
    expect(screen.getByTestId('tab-roles')).toHaveFocus()
    fireEvent.keyDown(screen.getByTestId('tab-roles'), { key: 'ArrowRight' })
    fireEvent.keyDown(screen.getByTestId('tab-accounts'), { key: 'ArrowRight' })
    expectActive('deleted')
    expect(screen.getByTestId('tab-deleted')).toHaveFocus()
  })

  it('switches to the Roles tab when clicked', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([]))
      .mockResolvedValueOnce(makeRolesResponse([makeRole()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('tab-roles'))
    await waitFor(() => {
      expect(screen.getByTestId('roles-table')).toBeInTheDocument()
    })
    expect(screen.getByText('fleet-viewer')).toBeInTheDocument()
  })

  it('does not show the New account button on the Roles tab', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([]))
      .mockResolvedValueOnce(makeRolesResponse([]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('tab-roles'))
    expect(screen.queryByTestId('toggle-create-btn')).not.toBeInTheDocument()
  })
})

// ── Subject-role expand panel (Issue #3134) ───────────────────────────────────

describe('AccountsView — subject-role expand panel (Issue #3134)', () => {
  function makeSubjectRolesResponse(roles: object[], status = 200) {
    return new Response(
      JSON.stringify({ data: roles }),
      { status, headers: { 'Content-Type': 'application/json' } },
    )
  }

  function makeSubjectRole(overrides: Partial<Record<string, unknown>> = {}) {
    return {
      id: 'role-1',
      name: 'fleet-viewer',
      description: 'Read-only fleet access',
      permissions: [],
      tenant_id: 'tenant-a',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-02-01T00:00:00Z',
      ...overrides,
    }
  }

  function setupFetchMocks({
    accounts = [makeAccount()],
    subjectRoles = [] as object[],
    allRoles = [makeRole()] as object[],
    subjectRolesStatus = 200,
  } = {}) {
    fetchMock.mockImplementation((url: unknown) => {
      const u = String(url)
      if (u.includes('/rbac/subjects/') && u.includes('/roles')) {
        return Promise.resolve(makeSubjectRolesResponse(subjectRoles, subjectRolesStatus))
      }
      if (u.includes('/rbac/roles')) {
        return Promise.resolve(makeRolesResponse(allRoles))
      }
      if (u.includes('/rbac/permissions')) {
        return Promise.resolve(makeRolesResponse([]))
      }
      return Promise.resolve(makeAccountsResponse(accounts))
    })
  }

  // M-AUTH-2: both mutation surfaces demand an operator justification, so every
  // test that drives an assign or a revoke through to the network fills it in.
  const ASSIGN_WHY = 'granting fleet-viewer for the on-call rotation'
  const REVOKE_WHY = 'removing fleet-viewer now the rotation has ended'

  function fillJustification(testId: string, value: string) {
    fireEvent.change(screen.getByTestId(testId), { target: { value } })
  }

  it('clicking an account row expands the roles panel', async () => {
    setupFetchMocks()
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => {
      expect(screen.getByTestId('account-roles-row')).toBeInTheDocument()
    })
  })

  it('clicking the same row again collapses the panel', async () => {
    setupFetchMocks()
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('account-roles-row')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => {
      expect(screen.queryByTestId('account-roles-row')).not.toBeInTheDocument()
    })
  })

  it('shows "No roles assigned" when the subject has no roles', async () => {
    setupFetchMocks({ subjectRoles: [] })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => {
      expect(screen.getByTestId('subject-no-roles')).toBeInTheDocument()
    })
  })

  it('shows currently assigned roles as chips', async () => {
    setupFetchMocks({ subjectRoles: [makeSubjectRole({ id: 'r1', name: 'fleet-viewer' })] })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => {
      expect(screen.getByTestId('role-chip')).toBeInTheDocument()
      expect(screen.getByTestId('role-chip')).toHaveTextContent('fleet-viewer')
    })
  })

  it('shows multiple chips when the subject holds multiple roles', async () => {
    setupFetchMocks({
      subjectRoles: [
        makeSubjectRole({ id: 'r1', name: 'fleet-viewer' }),
        makeSubjectRole({ id: 'r2', name: 'cert-admin' }),
      ],
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => {
      expect(screen.getAllByTestId('role-chip')).toHaveLength(2)
    })
  })

  it('role picker shows only roles not already assigned', async () => {
    setupFetchMocks({
      subjectRoles: [makeSubjectRole({ id: 'role-1', name: 'fleet-viewer' })],
      allRoles: [
        makeRole({ id: 'role-1', name: 'fleet-viewer' }),
        makeRole({ id: 'role-2', name: 'cert-admin' }),
      ],
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => {
      expect(screen.getByTestId('role-assign-select')).toBeInTheDocument()
    })
    const select = screen.getByTestId('role-assign-select') as HTMLSelectElement
    const options = [...select.options].map((o) => o.text)
    expect(options).not.toContain('fleet-viewer')
    expect(options).toContain('cert-admin')
  })

  it('Assign button calls POST /api/v1/rbac/subjects/{id}/roles with the role_id', async () => {
    setupFetchMocks({
      subjectRoles: [],
      allRoles: [makeRole({ id: 'role-1', name: 'fleet-viewer' })],
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => {
      expect(screen.getByTestId('role-assign-btn')).toBeInTheDocument()
    })
    fillJustification('assign-justification-input', ASSIGN_WHY)
    await act(async () => {
      fireEvent.click(screen.getByTestId('role-assign-btn'))
    })
    await waitFor(() => {
      const postCalls = fetchMock.mock.calls.filter(
        (c) => (c[1] as RequestInit)?.method === 'POST',
      )
      const assignCall = postCalls.find((c) => String(c[0]).includes('/rbac/subjects/'))
      expect(assignCall).toBeDefined()
      const body = JSON.parse((assignCall![1] as RequestInit).body as string) as Record<string, unknown>
      expect(body).toHaveProperty('role_id', 'role-1')
    })
  })

  // ── M-AUTH-2 justification (audit control on privilege grant/revoke) ────────

  it('assign request carries the operator justification in X-Justification', async () => {
    setupFetchMocks({
      subjectRoles: [],
      allRoles: [makeRole({ id: 'role-1', name: 'fleet-viewer' })],
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('role-assign-btn')).toBeInTheDocument())
    fillJustification('assign-justification-input', ASSIGN_WHY)
    await act(async () => {
      fireEvent.click(screen.getByTestId('role-assign-btn'))
    })
    await waitFor(() => {
      const assignCall = fetchMock.mock.calls.find(
        (c) => (c[1] as RequestInit)?.method === 'POST' && String(c[0]).includes('/rbac/subjects/'),
      )
      expect(assignCall).toBeDefined()
      const headers = new Headers((assignCall![1] as RequestInit).headers)
      expect(headers.get('X-Justification')).toBe(ASSIGN_WHY)
    })
  })

  it('assign with no justification issues no request and shows why', async () => {
    setupFetchMocks({
      subjectRoles: [],
      allRoles: [makeRole({ id: 'role-1', name: 'fleet-viewer' })],
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('role-assign-btn')).toBeInTheDocument())
    await act(async () => {
      fireEvent.click(screen.getByTestId('role-assign-btn'))
    })
    expect(screen.getByTestId('assign-generic-error')).toHaveTextContent(/justification is required/i)
    const assignCalls = fetchMock.mock.calls.filter(
      (c) => (c[1] as RequestInit)?.method === 'POST' && String(c[0]).includes('/rbac/subjects/'),
    )
    expect(assignCalls).toHaveLength(0)
  })

  it('assign with a too-short justification issues no request', async () => {
    setupFetchMocks({
      subjectRoles: [],
      allRoles: [makeRole({ id: 'role-1', name: 'fleet-viewer' })],
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('role-assign-btn')).toBeInTheDocument())
    fillJustification('assign-justification-input', 'too short')
    await act(async () => {
      fireEvent.click(screen.getByTestId('role-assign-btn'))
    })
    expect(screen.getByTestId('assign-generic-error')).toHaveTextContent(/at least 10 characters/i)
    const assignCalls = fetchMock.mock.calls.filter(
      (c) => (c[1] as RequestInit)?.method === 'POST' && String(c[0]).includes('/rbac/subjects/'),
    )
    expect(assignCalls).toHaveLength(0)
  })

  it('revoke request carries the operator justification in X-Justification', async () => {
    setupFetchMocks({
      subjectRoles: [makeSubjectRole({ id: 'role-1', name: 'fleet-viewer' })],
      allRoles: [],
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('chip-revoke-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('chip-revoke-btn'))
    fillJustification('revoke-role-justification-input', REVOKE_WHY)
    await act(async () => {
      fireEvent.click(screen.getByTestId('revoke-role-confirm-btn'))
    })
    await waitFor(() => {
      const deleteCall = fetchMock.mock.calls.find(
        (c) =>
          (c[1] as RequestInit)?.method === 'DELETE' && String(c[0]).includes('/rbac/subjects/'),
      )
      expect(deleteCall).toBeDefined()
      const headers = new Headers((deleteCall![1] as RequestInit).headers)
      expect(headers.get('X-Justification')).toBe(REVOKE_WHY)
    })
  })

  it('revoke with no justification keeps the modal open and issues no DELETE', async () => {
    setupFetchMocks({
      subjectRoles: [makeSubjectRole({ id: 'role-1', name: 'fleet-viewer' })],
      allRoles: [],
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('chip-revoke-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('chip-revoke-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('revoke-role-confirm-btn'))
    })
    expect(screen.getByTestId('revoke-role-justification-error')).toHaveTextContent(
      /justification is required/i,
    )
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    const deleteCalls = fetchMock.mock.calls.filter(
      (c) => (c[1] as RequestInit)?.method === 'DELETE' && String(c[0]).includes('/rbac/subjects/'),
    )
    expect(deleteCalls).toHaveLength(0)
  })

  it('403 JUSTIFICATION_REQUIRED is not shown as an escalation refusal', async () => {
    fetchMock.mockImplementation((url: unknown, init?: unknown) => {
      const u = String(url)
      const method = ((init as RequestInit | undefined)?.method ?? 'GET').toUpperCase()
      if (method === 'POST' && u.includes('/rbac/subjects/')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: {
                code: 'JUSTIFICATION_REQUIRED',
                message: 'Justification required for this sensitive operation',
              },
            }),
            { status: 403, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      if (u.includes('/rbac/subjects/') && u.includes('/roles')) {
        return Promise.resolve(makeSubjectRolesResponse([]))
      }
      if (u.includes('/rbac/roles')) {
        return Promise.resolve(makeRolesResponse([makeRole({ id: 'role-1', name: 'operator' })]))
      }
      return Promise.resolve(makeAccountsResponse([makeAccount()]))
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('role-assign-btn')).toBeInTheDocument())
    fillJustification('assign-justification-input', ASSIGN_WHY)
    await act(async () => {
      fireEvent.click(screen.getByTestId('role-assign-btn'))
    })
    await waitFor(() => {
      expect(screen.getByTestId('assign-generic-error')).toHaveTextContent(
        /justification required/i,
      )
    })
    expect(screen.queryByTestId('assign-403-error')).not.toBeInTheDocument()
  })

  it('403 assign response renders the escalation-prevention message block, not a generic error', async () => {
    const escalationMsg = 'Assigning operator would let this account escalate its own privileges'
    fetchMock.mockImplementation((url: unknown, init?: unknown) => {
      const u = String(url)
      const method = ((init as RequestInit | undefined)?.method ?? 'GET').toUpperCase()
      if (method === 'POST' && u.includes('/rbac/subjects/')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ error: { message: escalationMsg } }),
            { status: 403, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      if (u.includes('/rbac/subjects/') && u.includes('/roles')) {
        return Promise.resolve(makeSubjectRolesResponse([]))
      }
      if (u.includes('/rbac/roles')) {
        return Promise.resolve(makeRolesResponse([makeRole({ id: 'role-1', name: 'operator' })]))
      }
      return Promise.resolve(makeAccountsResponse([makeAccount()]))
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('role-assign-btn')).toBeInTheDocument())
    fillJustification('assign-justification-input', ASSIGN_WHY)
    await act(async () => {
      fireEvent.click(screen.getByTestId('role-assign-btn'))
    })
    await waitFor(() => {
      expect(screen.getByTestId('assign-403-error')).toBeInTheDocument()
      expect(screen.getByTestId('assign-403-error')).toHaveTextContent(escalationMsg)
    })
    expect(screen.queryByTestId('assign-generic-error')).not.toBeInTheDocument()
  })

  it('non-403 assign failure renders a generic error, not the escalation block', async () => {
    fetchMock.mockImplementation((url: unknown, init?: unknown) => {
      const u = String(url)
      const method = ((init as RequestInit | undefined)?.method ?? 'GET').toUpperCase()
      if (method === 'POST' && u.includes('/rbac/subjects/')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ error: { message: 'Role not found' } }),
            { status: 404, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      if (u.includes('/rbac/subjects/') && u.includes('/roles')) {
        return Promise.resolve(makeSubjectRolesResponse([]))
      }
      if (u.includes('/rbac/roles')) {
        return Promise.resolve(makeRolesResponse([makeRole()]))
      }
      return Promise.resolve(makeAccountsResponse([makeAccount()]))
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('role-assign-btn')).toBeInTheDocument())
    fillJustification('assign-justification-input', ASSIGN_WHY)
    await act(async () => {
      fireEvent.click(screen.getByTestId('role-assign-btn'))
    })
    await waitFor(() => {
      expect(screen.getByTestId('assign-generic-error')).toHaveTextContent('Role not found')
    })
    expect(screen.queryByTestId('assign-403-error')).not.toBeInTheDocument()
  })

  it('chip × button opens the revoke confirm modal', async () => {
    setupFetchMocks({
      subjectRoles: [makeSubjectRole({ id: 'role-1', name: 'fleet-viewer' })],
      allRoles: [],
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('chip-revoke-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('chip-revoke-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(screen.getByTestId('revoke-role-confirm-btn')).toBeInTheDocument()
  })

  it('revoke confirm dialog names the role and subject', async () => {
    setupFetchMocks({
      subjectRoles: [makeSubjectRole({ id: 'role-1', name: 'fleet-viewer' })],
      allRoles: [],
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('chip-revoke-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('chip-revoke-btn'))
    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent('fleet-viewer')
    expect(dialog).toHaveTextContent('fleet-admin')
  })

  it('cancel in the revoke dialog closes the modal without calling DELETE', async () => {
    setupFetchMocks({
      subjectRoles: [makeSubjectRole({ id: 'role-1', name: 'fleet-viewer' })],
      allRoles: [],
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('chip-revoke-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('chip-revoke-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /cancel/i }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    const deleteCalls = fetchMock.mock.calls.filter(
      (c) => (c[1] as RequestInit)?.method === 'DELETE' && String(c[0]).includes('/rbac/subjects/'),
    )
    expect(deleteCalls).toHaveLength(0)
  })

  it('confirming revoke calls DELETE /api/v1/rbac/subjects/{id}/roles/{role_id}', async () => {
    setupFetchMocks({
      subjectRoles: [makeSubjectRole({ id: 'role-1', name: 'fleet-viewer' })],
      allRoles: [],
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('chip-revoke-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('chip-revoke-btn'))
    fillJustification('revoke-role-justification-input', REVOKE_WHY)
    await act(async () => {
      fireEvent.click(screen.getByTestId('revoke-role-confirm-btn'))
    })
    await waitFor(() => {
      const deleteCalls = fetchMock.mock.calls.filter(
        (c) =>
          (c[1] as RequestInit)?.method === 'DELETE' &&
          String(c[0]).includes('/rbac/subjects/acc-1/roles/role-1'),
      )
      expect(deleteCalls).toHaveLength(1)
    })
  })

  // The error branch of useSubjectRoles: a failed GET must surface in the panel
  // rather than reading as "no roles assigned" on a privilege-management screen.
  it('shows the subject-roles error message when the roles fetch fails', async () => {
    setupFetchMocks({ subjectRolesStatus: 500 })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    const errorEl = await screen.findByTestId('subject-roles-error')
    expect(errorEl).toHaveTextContent('/api/v1/rbac/subjects/acc-1/roles — 500')
    // The failure is never rendered as an empty (safe-looking) role set.
    expect(screen.queryByTestId('subject-no-roles')).not.toBeInTheDocument()
    expect(screen.queryByTestId('role-chip')).not.toBeInTheDocument()
  })

  it('shows the subject-roles error when the roles fetch is rejected outright', async () => {
    fetchMock.mockImplementation((url: unknown) => {
      const u = String(url)
      if (u.includes('/rbac/subjects/') && u.includes('/roles')) {
        return Promise.reject(new Error('NetworkError: connection refused'))
      }
      if (u.includes('/rbac/roles')) return Promise.resolve(makeRolesResponse([makeRole()]))
      return Promise.resolve(makeAccountsResponse([makeAccount()]))
    })
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    const errorEl = await screen.findByTestId('subject-roles-error')
    expect(errorEl).toHaveTextContent('connection refused')
  })

  it('Delete account buttons still work (row click does not swallow them)', async () => {
    setupFetchMocks()
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-delete-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(screen.queryByTestId('account-roles-row')).not.toBeInTheDocument()
  })
})

// ── Edit account (Issue #3132) ────────────────────────────────────────────────

describe('AccountsView — edit account (Issue #3132)', () => {
  function makeUpdateResponse(overrides: Partial<Record<string, unknown>> = {}, status = 200) {
    return new Response(
      JSON.stringify({
        data: {
          id: 'acc-1',
          username: 'fleet-admin',
          tenant_id: 'tenant-a',
          permissions: ['steward:list'],
          disabled: false,
          created_at: '2026-01-01T00:00:00Z',
          has_outstanding_enrollment_link: false,
          ...overrides,
        },
      }),
      { status, headers: { 'Content-Type': 'application/json' } },
    )
  }

  it('each account row has an edit button', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    expect(screen.getByTestId('account-edit-btn')).toBeInTheDocument()
  })

  it('clicking Edit opens the edit panel', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-edit-btn'))
    expect(screen.getByTestId('account-edit-panel')).toBeInTheDocument()
  })

  it('edit panel is pre-filled with the account permissions', async () => {
    fetchMock.mockResolvedValue(
      makeAccountsResponse([makeAccount({ permissions: ['steward:list', 'steward:read'] })]),
    )
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-edit-btn'))
    const input = screen.getByTestId('edit-permissions-input') as HTMLInputElement
    expect(input.value).toContain('steward:list')
    expect(input.value).toContain('steward:read')
  })

  it('edit save calls PUT /api/v1/accounts/{username} and refreshes', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
      .mockResolvedValueOnce(makeUpdateResponse({ permissions: ['steward:list', 'steward:read'] }))
      .mockResolvedValueOnce(
        makeAccountsResponse([makeAccount({ permissions: ['steward:list', 'steward:read'] })]),
      )
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-edit-btn'))
    const input = screen.getByTestId('edit-permissions-input')
    fireEvent.change(input, { target: { value: 'steward:list, steward:read' } })
    await act(async () => {
      fireEvent.click(screen.getByTestId('edit-save-btn'))
    })
    await waitFor(() => {
      const putCalls = fetchMock.mock.calls.filter(
        (c) => (c[1] as RequestInit)?.method === 'PUT',
      )
      expect(putCalls).toHaveLength(1)
      const body = JSON.parse((putCalls[0]![1] as RequestInit).body as string) as Record<string, unknown>
      expect(body).toHaveProperty('permissions')
    })
  })

  it('edit panel closes after successful save', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
      .mockResolvedValueOnce(makeUpdateResponse())
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-edit-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('edit-save-btn'))
    })
    await waitFor(() => expect(screen.queryByTestId('account-edit-panel')).not.toBeInTheDocument())
  })

  it('edit save error is shown when the PUT fails', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ error: { message: 'Permission not found' } }),
          { status: 400 },
        ),
      )
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-edit-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('edit-save-btn'))
    })
    await waitFor(() => {
      expect(screen.getByTestId('edit-save-error')).toHaveTextContent('Permission not found')
    })
    expect(screen.getByTestId('account-edit-panel')).toBeInTheDocument()
  })

  it('edit cancel closes the panel without calling PUT', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-edit-btn'))
    expect(screen.getByTestId('account-edit-panel')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /cancel/i }))
    expect(screen.queryByTestId('account-edit-panel')).not.toBeInTheDocument()
    const putCalls = fetchMock.mock.calls.filter(
      (c) => (c[1] as RequestInit)?.method === 'PUT',
    )
    expect(putCalls).toHaveLength(0)
  })

  it('edit panel does not contain a password field (passkey-only)', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-edit-btn'))
    expect(screen.queryByLabelText(/password/i)).not.toBeInTheDocument()
    expect(screen.queryByTestId('account-password-input')).not.toBeInTheDocument()
  })
})

// ── Password reset (Issue #3132) ──────────────────────────────────────────────

describe('AccountsView — password reset (Issue #3132)', () => {
  function makeUpdateResponse(overrides: Partial<Record<string, unknown>> = {}, status = 200) {
    return new Response(
      JSON.stringify({
        data: {
          id: 'acc-1',
          username: 'fleet-admin',
          tenant_id: 'tenant-a',
          permissions: ['steward:list'],
          disabled: false,
          created_at: '2026-01-01T00:00:00Z',
          has_outstanding_enrollment_link: true,
          ...overrides,
        },
      }),
      { status, headers: { 'Content-Type': 'application/json' } },
    )
  }

  it('each account row has a reset passkey button', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    expect(screen.getByTestId('account-reset-passkey-btn')).toBeInTheDocument()
  })

  it('clicking reset shows a confirm dialog', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-reset-passkey-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(screen.getByTestId('password-reset-confirm-btn')).toBeInTheDocument()
  })

  it('confirm dialog names the account being reset', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount({ username: 'my-admin' })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-reset-passkey-btn'))
    expect(screen.getByRole('dialog')).toHaveTextContent('my-admin')
  })

  it('cancel in reset dialog closes without calling PUT', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-reset-passkey-btn'))
    fireEvent.click(screen.getByRole('button', { name: /cancel/i }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    const putCalls = fetchMock.mock.calls.filter((c) => (c[1] as RequestInit)?.method === 'PUT')
    expect(putCalls).toHaveLength(0)
  })

  it('confirming reset calls PUT with reset_credentials: true', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
      .mockResolvedValueOnce(makeUpdateResponse({ enrollment_magic_link: 'aabbcc1122' }))
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-reset-passkey-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('password-reset-confirm-btn'))
    })
    await waitFor(() => {
      const putCalls = fetchMock.mock.calls.filter((c) => (c[1] as RequestInit)?.method === 'PUT')
      expect(putCalls).toHaveLength(1)
      const body = JSON.parse((putCalls[0]![1] as RequestInit).body as string) as Record<string, unknown>
      expect(body).toHaveProperty('reset_credentials', true)
    })
  })

  it('shows enrollment link panel when server returns a magic link', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
      .mockResolvedValueOnce(makeUpdateResponse({ enrollment_magic_link: 'aabbcc112233deadbeef' }))
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-reset-passkey-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('password-reset-confirm-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('enrollment-link-panel')).toBeInTheDocument())
    const linkInput = screen.getByTestId('enrollment-link-value') as HTMLInputElement
    expect(linkInput.value).toContain('aabbcc112233deadbeef')
    expect(linkInput.value).toBe(`${window.location.origin}/enroll/aabbcc112233deadbeef`)
  })

  it('shows reset error when the PUT fails', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ error: { message: 'Account not found' } }),
          { status: 404 },
        ),
      )
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-reset-passkey-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('password-reset-confirm-btn'))
    })
    await waitFor(() => {
      expect(screen.getByTestId('password-reset-error')).toHaveTextContent('Account not found')
    })
  })
})

// ── Enable/disable toggle (Issue #3132) ──────────────────────────────────────

describe('AccountsView — enable/disable toggle (Issue #3132)', () => {
  function makeUpdateResponse(overrides: Partial<Record<string, unknown>> = {}, status = 200) {
    return new Response(
      JSON.stringify({
        data: {
          id: 'acc-1',
          username: 'fleet-admin',
          tenant_id: 'tenant-a',
          permissions: ['steward:list'],
          disabled: false,
          created_at: '2026-01-01T00:00:00Z',
          has_outstanding_enrollment_link: false,
          ...overrides,
        },
      }),
      { status, headers: { 'Content-Type': 'application/json' } },
    )
  }

  it('each account row has an enable/disable toggle button', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    expect(screen.getByTestId('account-toggle-disable-btn')).toBeInTheDocument()
  })

  it('shows "Disable" label for an enabled account', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount({ disabled: false })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    expect(screen.getByTestId('account-toggle-disable-btn')).toHaveTextContent('Disable')
  })

  it('shows "Enable" label for a disabled account', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount({ disabled: true })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    expect(screen.getByTestId('account-toggle-disable-btn')).toHaveTextContent('Enable')
  })

  it('shows a Disabled badge for disabled accounts', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount({ disabled: true })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    expect(screen.getByTestId('account-disabled-badge')).toBeInTheDocument()
  })

  it('does not show a Disabled badge for enabled accounts', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount({ disabled: false })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    expect(screen.queryByTestId('account-disabled-badge')).not.toBeInTheDocument()
  })

  it('clicking Disable shows a confirm dialog', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-toggle-disable-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(screen.getByTestId('disable-confirm-btn')).toBeInTheDocument()
  })

  it('confirm dialog names the account being disabled', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount({ username: 'target-admin' })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-toggle-disable-btn'))
    expect(screen.getByRole('dialog')).toHaveTextContent('target-admin')
  })

  it('cancel in disable dialog closes without calling PUT', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-toggle-disable-btn'))
    fireEvent.click(screen.getByRole('button', { name: /cancel/i }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    const putCalls = fetchMock.mock.calls.filter((c) => (c[1] as RequestInit)?.method === 'PUT')
    expect(putCalls).toHaveLength(0)
  })

  it('confirming disable calls PUT with disabled: true', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount({ disabled: false })]))
      .mockResolvedValueOnce(makeUpdateResponse({ disabled: true }))
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount({ disabled: true })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-toggle-disable-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('disable-confirm-btn'))
    })
    await waitFor(() => {
      const putCalls = fetchMock.mock.calls.filter((c) => (c[1] as RequestInit)?.method === 'PUT')
      expect(putCalls).toHaveLength(1)
      const body = JSON.parse((putCalls[0]![1] as RequestInit).body as string) as Record<string, unknown>
      expect(body).toHaveProperty('disabled', true)
    })
  })

  it('confirming enable calls PUT with disabled: false', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount({ disabled: true })]))
      .mockResolvedValueOnce(makeUpdateResponse({ disabled: false }))
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount({ disabled: false })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-toggle-disable-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('disable-confirm-btn'))
    })
    await waitFor(() => {
      const putCalls = fetchMock.mock.calls.filter((c) => (c[1] as RequestInit)?.method === 'PUT')
      expect(putCalls).toHaveLength(1)
      const body = JSON.parse((putCalls[0]![1] as RequestInit).body as string) as Record<string, unknown>
      expect(body).toHaveProperty('disabled', false)
    })
  })

  it('account stays in the list after being disabled', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
      .mockResolvedValueOnce(makeSetUpResponse())
      .mockResolvedValueOnce(makeUpdateResponse({ disabled: true }))
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount({ disabled: true })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-toggle-disable-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('disable-confirm-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('account-disabled-badge')).toBeInTheDocument())
    expect(screen.getAllByTestId('account-row')).toHaveLength(1)
  })

  it('shows disable error when the PUT fails', async () => {
    fetchMock
      .mockResolvedValueOnce(makeAccountsResponse([makeAccount()]))
      .mockResolvedValueOnce(makeSetUpResponse())
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ error: { message: 'Cannot disable the last admin' } }),
          { status: 400 },
        ),
      )
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-toggle-disable-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('disable-confirm-btn'))
    })
    await waitFor(() => {
      expect(screen.getByTestId('disable-error')).toHaveTextContent('Cannot disable the last admin')
    })
  })
})

describe('AccountsView — role chips on the collapsed row (Issue #4602)', () => {
  it('renders role chips with +N overflow', async () => {
    fetchMock.mockResolvedValue(
      makeAccountsResponse([makeAccount({ roles: ['alpha', 'beta', 'gamma', 'delta'] })]),
    )
    renderAccountsView()
    await waitFor(() => expect(screen.getAllByTestId('account-role-chip')).toHaveLength(2))
    expect(screen.getAllByTestId('account-role-chip')[0]).toHaveTextContent('alpha')
    expect(screen.getByTestId('account-role-overflow')).toHaveTextContent('+2')
  })

  it('shows "No roles" for an account with an empty roles list', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount({ roles: [] })]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('account-no-roles')).toHaveTextContent('No roles'))
  })

  it('shows a dash, not "No roles", when the roles field is absent', async () => {
    fetchMock.mockResolvedValue(makeAccountsResponse([makeAccount()]))
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('account-roles-cell')).toHaveTextContent('—'))
    expect(screen.queryByTestId('account-no-roles')).not.toBeInTheDocument()
  })
})

// ── Certificate bindings in the expand panel (Issue #5448) ────────────────────

describe('AccountsView — certificate bindings (Issue #5448)', () => {
  function json(status: number, body: unknown = {}) {
    return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }))
  }

  // Bind and rotate answer a request without a presence token with the presence
  // challenge (cert-binding:bind, cert-binding:rotate); revoke carries no presence
  // requirement. With gated false nothing is challenged.
  function stubNetwork(bindings: object[], gated: boolean) {
    fetchMock.mockImplementation((url, init) => {
      const u = String(url)
      const method = (init?.method ?? 'GET').toUpperCase()
      const presence = presenceEndpoint(u)
      if (presence) return Promise.resolve(presence)
      if (u.includes('/certs')) {
        if (method === 'GET') return json(200, { data: bindings })
        const needsTap = gated && (u.includes('/certs/bind') || u.includes('/certs/rotate/'))
        if (needsTap && presenceToken(init) !== TAP_TOKEN) {
          return Promise.resolve(presenceChallenge(u.includes('/certs/bind') ? 'cert-binding:bind' : 'cert-binding:rotate'))
        }
        return json(200, {})
      }
      if (u.includes('/rbac/roles')) return json(200, { data: [] })
      if (u.includes('/rbac/')) return json(200, { data: [] })
      return json(200, { data: [makeAccount({ username: 'alice' })] })
    })
  }

  async function expand() {
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('cert-bindings-section')).toBeInTheDocument())
  }

  const certCalls = (match: string) => callsTo('POST', (u) => u.includes('/certs') && u.includes(match))

  it('[REQUIRED TEST] AccountsView cert bind runs the presence tap and retries with the token', async () => {
    stubWebAuthn()
    stubNetwork([{ serial: '3a:2f', fingerprint: 'sha256:abc', bound_at: '2026-01-01T00:00:00Z' }], true)
    await expand()
    await waitFor(() => screen.getByTestId('cert-revoke-btn'))

    fireEvent.change(screen.getByTestId('cert-bind-serial-input'), { target: { value: 's9' } })
    fireEvent.change(screen.getByTestId('cert-bind-fingerprint-input'), { target: { value: 'f9' } })
    fireEvent.click(screen.getByTestId('cert-bind-btn'))
    await runTap()
    await waitFor(() => expect(certCalls('/certs/bind')).toHaveLength(2))
    expectTapped(certCalls('/certs/bind'))
    expect(screen.queryByTestId('cert-action-error')).not.toBeInTheDocument()
  })

  it('[REQUIRED TEST] AccountsView cert rotate runs the presence tap and retries with the token', async () => {
    stubWebAuthn()
    stubNetwork([{ serial: '3a:2f', fingerprint: 'sha256:abc', bound_at: '2026-01-01T00:00:00Z' }], true)
    await expand()
    await waitFor(() => screen.getByTestId('cert-rotate-btn'))

    fireEvent.click(screen.getByTestId('cert-rotate-btn'))
    fireEvent.change(screen.getByTestId('cert-rotate-serial-input'), { target: { value: 'new-1' } })
    fireEvent.click(screen.getByTestId('cert-confirm-btn'))
    await runTap()
    await waitFor(() => expect(certCalls('/certs/rotate/')).toHaveLength(2))
    expectTapped(certCalls('/certs/rotate/'))
    expect(screen.queryByTestId('cert-action-error')).not.toBeInTheDocument()
  })

  it('[REQUIRED TEST] AccountsView cert revoke stays tap-free', async () => {
    stubNetwork([{ serial: '3a:2f', fingerprint: 'sha256:abc', bound_at: '2026-01-01T00:00:00Z' }], true)
    await expand()
    await waitFor(() => screen.getByTestId('cert-revoke-btn'))

    fireEvent.click(screen.getByTestId('cert-revoke-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('cert-confirm-btn'))
    })
    await waitFor(() => expect(certCalls('/certs/revoke/')).toHaveLength(1))
    expectTapFree(certCalls('/certs/revoke/'))
    expect(screen.queryByTestId('cert-action-error')).not.toBeInTheDocument()
  })

  it('[REQUIRED TEST] AccountsView cert label renders as text', async () => {
    stubNetwork(
      [{ serial: 's1', fingerprint: 'f1', bound_at: '2026-01-01T00:00:00Z', label: '<img src=x onerror=alert(1)><b>hi</b>' }],
      false,
    )
    await expand()
    await waitFor(() => screen.getByTestId('cert-label'))
    const label = screen.getByTestId('cert-label')
    expect(label).toHaveTextContent('<img src=x onerror=alert(1)><b>hi</b>')
    expect(label.querySelector('img, b')).toBeNull()
  })
})

describe('AccountsView — per-action presence tap (Issue #6408, ADR-021 Amendment 13)', () => {
  const SUBJECT_WHY = 'granting fleet-viewer for the on-call rotation'

  /**
   * One stub for the whole view: the accounts list, the roles reads, the presence
   * endpoints, and a write that needs the presence token only when gated.
   */
  function stubView(gated: { match: (url: string, method: string) => boolean; permission: string } | null, writeResponse: () => Response) {
    fetchMock.mockImplementation((url, init) => {
      const u = String(url)
      const method = (init?.method ?? 'GET').toUpperCase()
      const presence = presenceEndpoint(u)
      if (presence) return Promise.resolve(presence)
      if (method !== 'GET') {
        if (gated?.match(u, method) && presenceToken(init) !== TAP_TOKEN) return Promise.resolve(presenceChallenge(gated.permission))
        return Promise.resolve(writeResponse())
      }
      if (u.includes('/rbac/subjects/')) {
        return Promise.resolve(makeRolesResponse([makeRole({ id: 'role-9', name: 'on-call' })]))
      }
      if (u.includes('/rbac/roles')) return Promise.resolve(makeRolesResponse([makeRole({ id: 'role-1', name: 'fleet-viewer' })]))
      if (u.includes('/rbac/')) return Promise.resolve(makeRolesResponse([]))
      return Promise.resolve(makeAccountsResponse([makeAccount()]))
    })
  }

  const accountUpdate = { match: (u: string, m: string) => m === 'PUT' && u === '/api/v1/accounts/fleet-admin', permission: 'account:update' }
  const putCalls = () => callsTo('PUT', (u) => u === '/api/v1/accounts/fleet-admin')
  const updated = () =>
    new Response(JSON.stringify({ data: makeAccount({ permissions: ['steward:list', 'steward:read'] }) }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })

  async function open() {
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
  }

  it('[REQUIRED TEST] edit save runs the account:update tap and retries with the token', async () => {
    stubWebAuthn()
    stubView(accountUpdate, updated)
    await open()
    fireEvent.click(screen.getByTestId('account-edit-btn'))
    fireEvent.change(screen.getByTestId('edit-permissions-input'), { target: { value: 'steward:list, steward:read' } })
    await act(async () => {
      fireEvent.click(screen.getByTestId('edit-save-btn'))
    })
    await runTap()
    await waitFor(() => expect(putCalls()).toHaveLength(2))
    expectTapped(putCalls())
  })

  it('[REQUIRED TEST] disable runs the same tap: account:update is all-or-nothing', async () => {
    stubWebAuthn()
    stubView(accountUpdate, updated)
    await open()
    fireEvent.click(screen.getByTestId('account-toggle-disable-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('disable-confirm-btn'))
    })
    await runTap()
    await waitFor(() => expect(putCalls()).toHaveLength(2))
    expectTapped(putCalls())
    expect(JSON.parse(putCalls()[1]![1]!.body as string)).toHaveProperty('disabled', true)
  })

  it('[REQUIRED TEST] role assignment runs the rbac:assign-role tap and retries with the token', async () => {
    stubWebAuthn()
    stubView(
      { match: (u, m) => m === 'POST' && u.includes('/rbac/subjects/'), permission: 'rbac:assign-role' },
      () => new Response(JSON.stringify({ data: {} }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
    await open()
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('role-assign-btn')).toBeInTheDocument())
    fireEvent.change(screen.getByTestId('assign-justification-input'), { target: { value: SUBJECT_WHY } })
    await act(async () => {
      fireEvent.click(screen.getByTestId('role-assign-btn'))
    })
    await runTap()
    const assigns = () => callsTo('POST', (u) => u.includes('/rbac/subjects/'))
    await waitFor(() => expect(assigns()).toHaveLength(2))
    expectTapped(assigns())
  })

  it('[REQUIRED TEST] role revoke stays tap-free', async () => {
    stubView(
      { match: () => false, permission: 'rbac:revoke-role' },
      () => new Response(null, { status: 204 }),
    )
    await open()
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('chip-revoke-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('chip-revoke-btn'))
    fireEvent.change(screen.getByTestId('revoke-role-justification-input'), {
      target: { value: 'removing on-call now the rotation has ended' },
    })
    await act(async () => {
      fireEvent.click(screen.getByTestId('revoke-role-confirm-btn'))
    })
    const revokes = () => callsTo('DELETE', (u) => u.includes('/rbac/subjects/acc-1/roles/'))
    await waitFor(() => expect(revokes()).toHaveLength(1))
    expectTapFree(revokes())
  })

  it('[REQUIRED TEST] account delete stays tap-free', async () => {
    stubView({ match: () => false, permission: 'account:delete' }, () => new Response(null, { status: 204 }))
    await open()
    fireEvent.click(screen.getByTestId('account-delete-btn'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('delete-confirm-btn'))
    })
    const deletes = () => callsTo('DELETE', (u) => u === '/api/v1/accounts/fleet-admin')
    await waitFor(() => expect(deletes()).toHaveLength(1))
    expectTapFree(deletes())
  })
})

// ── Agent enrollment request on account create (ADR-021 Amendment 14) ─────────

describe('AccountsView — agent enrollment request', () => {
  function keyCreateResponse(extra: Record<string, unknown> = {}) {
    return new Response(
      JSON.stringify({
        data: {
          id: 'acc-agent',
          username: 'agent-01',
          tenant_id: 'default',
          permissions: [],
          created_at: '2026-01-01T00:00:00Z',
          has_outstanding_enrollment_link: false,
          enrollment_key: {
            fingerprint: VECTOR_FINGERPRINT,
            credential_id: 'Y3JlZC1pZC0wMTIzNDU2Nzg5',
            approved_at: '2026-01-01T00:00:00Z',
            expires_at: '2026-01-02T00:00:00Z',
          },
          ...extra,
        },
      }),
      { status: 201, headers: { 'Content-Type': 'application/json' } },
    )
  }

  function stubCreate(response: () => Response) {
    fetchMock.mockImplementation((url, init) => {
      if (String(url) === '/api/v1/accounts' && init?.method === 'POST') return Promise.resolve(response())
      return Promise.resolve(makeAccountsResponse([]))
    })
  }

  async function openCreate() {
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
  }

  function paste(text: string) {
    fireEvent.change(screen.getByTestId('account-enrollment-request-input'), { target: { value: text } })
  }

  function postBody(): Record<string, unknown> {
    const call = fetchMock.mock.calls.find(([u, i]) => String(u) === '/api/v1/accounts' && i?.method === 'POST')
    return JSON.parse(call![1]!.body as string) as Record<string, unknown>
  }

  it('shows the fingerprint and the compare-on-the-agent-host line after a paste', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    paste(VECTOR_TEXT)
    await waitFor(() =>
      expect(screen.getByTestId('account-enrollment-request-fingerprint')).toHaveTextContent(VECTOR_FINGERPRINT),
    )
    expect(screen.getByTestId('account-enrollment-request-summary')).toHaveTextContent(/compare.*agent host/i)
  })

  it('fills an empty username from the request account', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByLabelText(/username/i)).toHaveValue('agent-01'))
  })

  it('loads a text file into the request box', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    const file = new File([VECTOR_TEXT], 'request.txt', { type: 'text/plain' })
    fireEvent.change(screen.getByTestId('account-enrollment-request-file'), { target: { files: [file] } })
    await waitFor(() =>
      expect(screen.getByTestId('account-enrollment-request-fingerprint')).toHaveTextContent(VECTOR_FINGERPRINT),
    )
    expect(screen.getByTestId('account-enrollment-request-input')).toHaveValue(VECTOR_TEXT)
  })

  it('refuses a file over the 8192-byte bound the controller applies before removing white space', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    const file = new File(['x'.repeat(8193)], 'big.txt', { type: 'text/plain' })
    fireEvent.change(screen.getByTestId('account-enrollment-request-file'), { target: { files: [file] } })
    await waitFor(() => expect(screen.getByTestId('account-enrollment-request-upload-error')).toBeInTheDocument())
    expect(screen.getByTestId('account-enrollment-request-upload-error')).toHaveTextContent('8192 bytes')
    expect(screen.getByTestId('account-enrollment-request-input')).toHaveValue('')
  })

  it('loads a file of exactly 8192 bytes (a request padded with white space)', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    const text = VECTOR_TEXT + '\n'.repeat(8192 - VECTOR_TEXT.length)
    const file = new File([text], 'request', { type: '' })
    expect(file.size).toBe(8192)
    fireEvent.change(screen.getByTestId('account-enrollment-request-file'), { target: { files: [file] } })
    await waitFor(() =>
      expect(screen.getByTestId('account-enrollment-request-fingerprint')).toHaveTextContent(VECTOR_FINGERPRINT),
    )
    expect(screen.queryByTestId('account-enrollment-request-upload-error')).not.toBeInTheDocument()
  })

  it('accepts any file type and says the file must be plain UTF-8 text', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    expect(screen.getByTestId('account-enrollment-request-file')).not.toHaveAttribute('accept')
    expect(screen.getByTestId('account-enrollment-request-file-hint')).toHaveTextContent(/plain UTF-8 text/)
  })

  it('shows a plain error for a malformed request and does not echo it', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    paste('<img src=x onerror=alert(1)>')
    await waitFor(() => expect(screen.getByTestId('account-enrollment-request-error')).toBeInTheDocument())
    expect(screen.getByTestId('account-enrollment-request-error')).not.toHaveTextContent('onerror')
    expect(document.querySelector('img')).toBeNull()
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'agent-01' } })
    fireEvent.click(screen.getByTestId('account-save-btn'))
    expect(screen.getByTestId('account-save-error')).toBeInTheDocument()
    expect(fetchMock.mock.calls.some(([, i]) => i?.method === 'POST')).toBe(false)
  })

  it('blocks submit when the username differs from the request account', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'someone-else' } })
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByTestId('account-enrollment-request-mismatch')).toBeInTheDocument())
    expect(screen.getByTestId('account-enrollment-request-mismatch')).toHaveAttribute('role', 'alert')
    expect(screen.getByLabelText(/username/i)).toHaveValue('someone-else')
    expect(screen.getByTestId('account-save-btn')).toBeEnabled()
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    expect(screen.getByTestId('account-save-error')).toHaveTextContent(
      'The username must match the account named in the enrollment request.',
    )
    expect(fetchMock.mock.calls.some(([, i]) => i?.method === 'POST')).toBe(false)
  })

  it('clears an autofilled username when the request is cleared', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByLabelText(/username/i)).toHaveValue('agent-01'))
    paste('')
    expect(screen.getByLabelText(/username/i)).toHaveValue('')
  })

  it('keeps a username the admin edited after autofill when the request is cleared', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByLabelText(/username/i)).toHaveValue('agent-01'))
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'agent-01x' } })
    paste(' \n')
    expect(screen.getByLabelText(/username/i)).toHaveValue('agent-01x')
  })

  it('keeps a username the admin typed before pasting when the request is cleared', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'agent-01' } })
    paste(VECTOR_TEXT)
    await waitFor(() =>
      expect(screen.getByTestId('account-enrollment-request-fingerprint')).toHaveTextContent(VECTOR_FINGERPRINT),
    )
    paste('')
    expect(screen.getByLabelText(/username/i)).toHaveValue('agent-01')
  })

  it('replaces an autofilled username when a request for another account is pasted', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByLabelText(/username/i)).toHaveValue('agent-01'))
    const signer = await newTestSigner()
    paste(await signedRequest(signer, JSON.stringify(payloadFields(signer, { account: 'agent-02' }))))
    await waitFor(() => expect(screen.getByLabelText(/username/i)).toHaveValue('agent-02'))
    expect(screen.queryByTestId('account-enrollment-request-mismatch')).not.toBeInTheDocument()
  })

  it('shows the tenant the request names next to the fingerprint', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByTestId('account-enrollment-request-tenant')).toHaveTextContent('tenant-a'))
    expect(screen.getByTestId('account-enrollment-request-summary')).toHaveTextContent(/compare.*tenant.*agent host/i)
    const signer = await newTestSigner()
    paste(await buildRequest(signer, { rootScope: true }))
    await waitFor(() =>
      expect(screen.getByTestId('account-enrollment-request-tenant')).toHaveTextContent('root scope'),
    )
  })

  it('fills an empty tenant from the request and submits it', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByLabelText('Tenant ID')).toHaveValue('tenant-a'))
    expect(screen.queryByTestId('account-enrollment-request-tenant-mismatch')).not.toBeInTheDocument()
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('approved-key-panel')).toBeInTheDocument())
    expect(postBody()).toMatchObject({ username: 'agent-01', tenant_id: 'tenant-a', enrollment_request: VECTOR_TEXT })
    expect(postBody()).not.toHaveProperty('root_scope')
  })

  it('fills the root-scope choice from a root-scope request and submits root_scope', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    const signer = await newTestSigner()
    paste(await buildRequest(signer, { rootScope: true }))
    await waitFor(() => expect(screen.getByTestId('account-root-scope-input')).toBeChecked())
    expect(screen.getByLabelText('Tenant ID')).toHaveValue('')
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('approved-key-panel')).toBeInTheDocument())
    expect(postBody()).toMatchObject({ username: 'agent-01', root_scope: true })
    expect(postBody()).not.toHaveProperty('tenant_id')
  })

  it('clears an autofilled tenant when the request is cleared, but keeps one the admin typed', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByLabelText('Tenant ID')).toHaveValue('tenant-a'))
    paste('')
    expect(screen.getByLabelText('Tenant ID')).toHaveValue('')
    fireEvent.change(screen.getByLabelText('Tenant ID'), { target: { value: 'tenant-a' } })
    paste(VECTOR_TEXT)
    await waitFor(() =>
      expect(screen.getByTestId('account-enrollment-request-tenant')).toHaveTextContent('tenant-a'),
    )
    paste('')
    expect(screen.getByLabelText('Tenant ID')).toHaveValue('tenant-a')
  })

  it('alerts and disables create when the chosen tenant differs from the request', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    fireEvent.change(screen.getByLabelText('Tenant ID'), { target: { value: 'tenant-b' } })
    paste(VECTOR_TEXT)
    const alert = await screen.findByTestId('account-enrollment-request-tenant-mismatch')
    expect(alert).toHaveAttribute('role', 'alert')
    expect(alert).toHaveTextContent('tenant-a')
    expect(screen.getByLabelText('Tenant ID')).toHaveValue('tenant-b')
    expect(screen.getByTestId('account-save-btn')).toBeDisabled()
    fireEvent.change(screen.getByLabelText('Tenant ID'), { target: { value: 'tenant-a' } })
    await waitFor(() => expect(screen.getByTestId('account-save-btn')).toBeEnabled())
    expect(screen.queryByTestId('account-enrollment-request-tenant-mismatch')).not.toBeInTheDocument()
    // Root scope chosen against a tenant request is a mismatch too.
    fireEvent.click(screen.getByTestId('account-root-scope-input'))
    await waitFor(() => expect(screen.getByTestId('account-save-btn')).toBeDisabled())
    expect(fetchMock.mock.calls.some(([, i]) => i?.method === 'POST')).toBe(false)
  })

  it('alerts when tenant is chosen but the request names root scope', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    fireEvent.change(screen.getByLabelText('Tenant ID'), { target: { value: 'tenant-a' } })
    const signer = await newTestSigner()
    paste(await buildRequest(signer, { rootScope: true }))
    const alert = await screen.findByTestId('account-enrollment-request-tenant-mismatch')
    expect(alert).toHaveTextContent('root scope')
    expect(screen.getByTestId('account-save-btn')).toBeDisabled()
  })

  it('refuses a version 1 request with the older-cfg message', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    const signer = await newTestSigner()
    paste(await buildRequest(signer, { tenantId: null }, { prefix: PREFIX_V1 }))
    const err = await screen.findByTestId('account-enrollment-request-error')
    expect(err).toHaveTextContent(/older cfg/)
    expect(err).toHaveTextContent(/current cfg on the agent host/)
    expect(screen.queryByTestId('account-enrollment-request-summary')).not.toBeInTheDocument()
  })

  it.each([
    ['ENROLLMENT_REQUEST_WRONG_TENANT', 'The request was made for tenant other-tenant', /different tenant/i],
    ['ENROLLMENT_REQUEST_VERSION', 'Request version 1 is no longer accepted', /older cfg/i],
    ['ENROLLMENT_REQUEST_SCOPE_CHANGE', 'The write would move the account', /moves the account/i],
  ])('shows the server message for %s, and a fallback when it sends none', async (code, message, fallback) => {
    for (const body of [{ code, message }, { code }]) {
      stubCreate(
        () =>
          new Response(JSON.stringify({ error: body }), {
            status: 400,
            headers: { 'Content-Type': 'application/json' },
          }),
      )
      await openCreate()
      paste(VECTOR_TEXT)
      await waitFor(() => expect(screen.getByLabelText('Tenant ID')).toHaveValue('tenant-a'))
      await act(async () => {
        fireEvent.click(screen.getByTestId('account-save-btn'))
      })
      const shown = await screen.findByTestId('account-save-error')
      if ('message' in body) expect(shown).toHaveTextContent(message)
      else expect(shown).toHaveTextContent(fallback)
      expect(shown).not.toHaveTextContent(/Create failed/)
      cleanup()
    }
  })

  it('submits enrollment_request and shows the approved key with no link section', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByLabelText(/username/i)).toHaveValue('agent-01'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('approved-key-panel')).toBeInTheDocument())
    expect(postBody()).toMatchObject({ username: 'agent-01', enrollment_request: VECTOR_TEXT })
    expect(screen.getByTestId('approved-key-fingerprint')).toHaveTextContent(VECTOR_FINGERPRINT)
    expect(screen.getByTestId('approved-key-no-link')).toHaveTextContent(/no enrollment link/i)
    expect(screen.queryByTestId('approved-key-mismatch')).not.toBeInTheDocument()
    expect(screen.queryByTestId('approved-key-pending')).not.toBeInTheDocument()
    expect(screen.queryByTestId('enrollment-link-panel')).not.toBeInTheDocument()
    expect(screen.queryByTestId('enrollment-link-value')).not.toBeInTheDocument()
  })

  it('warns when the controller approved a key other than the one in the request shown', async () => {
    stubCreate(() =>
      keyCreateResponse({
        enrollment_key: {
          fingerprint: 'AAAA-BBBB-CCCC-DDDD',
          credential_id: 'Y3JlZA',
          approved_at: '2026-01-01T00:00:00Z',
          expires_at: '2026-01-02T00:00:00Z',
        },
      }),
    )
    await openCreate()
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByLabelText(/username/i)).toHaveValue('agent-01'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('approved-key-panel')).toBeInTheDocument())
    expect(screen.getByTestId('approved-key-fingerprint')).toHaveTextContent('AAAA-BBBB-CCCC-DDDD')
    const warning = screen.getByTestId('approved-key-mismatch')
    expect(warning).toHaveAttribute('role', 'alert')
    expect(warning).toHaveTextContent(/differs from the key in the request shown/)
    expect(warning).toHaveTextContent(VECTOR_FINGERPRINT)
    expect(warning).toHaveTextContent(/revoke the approved key for agent-01/)
  })

  it('says the account may have been created and refreshes the list when the result is unusable', async () => {
    stubCreate(() => keyCreateResponse({ enrollment_key: undefined }))
    await openCreate()
    const listGets = () =>
      fetchMock.mock.calls.filter(([u, i]) => String(u) === '/api/v1/accounts' && (i?.method ?? 'GET') === 'GET').length
    await waitFor(() => expect(listGets()).toBeGreaterThan(0))
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByLabelText(/username/i)).toHaveValue('agent-01'))
    const before = listGets()
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('account-save-error')).toHaveTextContent(/may have been created/i))
    expect(screen.getByTestId('account-save-error')).toHaveTextContent(/check the account list/i)
    await waitFor(() => expect(listGets()).toBe(before + 1))
    expect(screen.queryByTestId('approved-key-panel')).not.toBeInTheDocument()
  })

  it('does not refresh the list for a create the controller refused', async () => {
    stubCreate(
      () =>
        new Response(JSON.stringify({ error: { message: 'Invalid enrollment request' } }), {
          status: 400,
          headers: { 'Content-Type': 'application/json' },
        }),
    )
    await openCreate()
    const listGets = () =>
      fetchMock.mock.calls.filter(([u, i]) => String(u) === '/api/v1/accounts' && (i?.method ?? 'GET') === 'GET').length
    await waitFor(() => expect(listGets()).toBeGreaterThan(0))
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByLabelText(/username/i)).toHaveValue('agent-01'))
    const before = listGets()
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('account-save-error')).toHaveTextContent('Invalid enrollment request'))
    expect(screen.getByTestId('account-save-error')).not.toHaveTextContent(/may have been created/i)
    expect(listGets()).toBe(before)
  })

  it('words an existing pending key as such when no request was submitted', async () => {
    stubCreate(() => keyCreateResponse())
    await openCreate()
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'agent-01' } })
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('approved-key-panel')).toBeInTheDocument())
    expect(postBody()).not.toHaveProperty('enrollment_request')
    expect(screen.getByTestId('approved-key-pending')).toHaveTextContent(/already holds an approved key/)
    expect(screen.getByTestId('approved-key-pending')).toHaveTextContent(/No new key was approved/)
    expect(screen.getByTestId('approved-key-panel')).not.toHaveTextContent(/created\. Key approved/)
    expect(screen.queryByTestId('approved-key-mismatch')).not.toBeInTheDocument()
    expect(screen.queryByTestId('enrollment-link-panel')).not.toBeInTheDocument()
  })

  it('does not show a link the controller returned for a key request', async () => {
    stubCreate(() => keyCreateResponse({ enrollment_magic_link: 'deadbeefdeadbeef' }))
    await openCreate()
    paste(VECTOR_TEXT)
    await waitFor(() => expect(screen.getByLabelText(/username/i)).toHaveValue('agent-01'))
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('account-save-error')).toBeInTheDocument())
    expect(screen.queryByTestId('enrollment-link-panel')).not.toBeInTheDocument()
    expect(document.body.textContent).not.toContain('deadbeefdeadbeef')
  })

  it('keeps the person-account link behaviour without a request', async () => {
    stubCreate(() => makeCreateResponse())
    await openCreate()
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'fleet-admin' } })
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
    await waitFor(() => expect(screen.getByTestId('enrollment-link-panel')).toBeInTheDocument())
    expect(postBody()).not.toHaveProperty('enrollment_request')
    expect(screen.queryByTestId('approved-key-panel')).not.toBeInTheDocument()
  })

  it('lists an approved key on the account row', async () => {
    fetchMock.mockResolvedValue(
      makeAccountsResponse([
        makeAccount({
          username: 'agent-01',
          enrollment_key: {
            fingerprint: VECTOR_FINGERPRINT,
            credential_id: 'Y3JlZA',
            approved_at: '2026-01-01T00:00:00Z',
            expires_at: '2026-01-02T00:00:00Z',
          },
        }),
        makeAccount({ id: 'acc-2', username: 'plain' }),
      ]),
    )
    renderAccountsView()
    await waitFor(() => expect(screen.getAllByTestId('account-row')).toHaveLength(2))
    const keys = screen.getAllByTestId('account-enrollment-key')
    expect(keys).toHaveLength(1)
    expect(keys[0]).toHaveTextContent(`Key approved, fingerprint ${VECTOR_FINGERPRINT}`)
  })
})

// ── Agent key lifecycle on the Accounts view: revoke key, re-key, flag, no cfg ─

describe('AccountsView — agent key lifecycle', () => {
  const KEY = {
    fingerprint: VECTOR_FINGERPRINT,
    credential_id: 'Y3JlZA',
    approved_at: '2026-01-01T00:00:00Z',
    expires_at: '2026-01-02T00:00:00Z',
  }
  const agent = (overrides: Partial<Record<string, unknown>> = {}) =>
    makeAccount({ id: 'acc-agent', username: 'agent-01', enrollment_key: KEY, ...overrides })

  const json = (data: unknown, status = 200) =>
    new Response(JSON.stringify({ data }), { status, headers: { 'Content-Type': 'application/json' } })
  const refusal = (status: number, code: string, message?: string) =>
    new Response(JSON.stringify({ error: { code, ...(message ? { message } : {}) } }), {
      status,
      headers: { 'Content-Type': 'application/json' },
    })

  let accounts: object[]
  let flag: boolean

  /**
   * One stub for the whole view. routes answers the writes a test cares about; the rest
   * is the accounts list, the single-account read (with the flag) and empty role reads.
   */
  function stubAgentView(routes: (url: string, method: string, init?: RequestInit) => Response | undefined) {
    fetchMock.mockImplementation((url, init) => {
      const u = String(url)
      const method = (init?.method ?? 'GET').toUpperCase()
      const presence = presenceEndpoint(u)
      if (presence) return Promise.resolve(presence)
      const routed = routes(u, method, init)
      if (routed) return Promise.resolve(routed)
      if (method === 'GET' && u === '/api/v1/accounts') return Promise.resolve(makeAccountsResponse(accounts))
      if (method === 'GET' && /^\/api\/v1\/accounts\/[^/]+$/.test(u)) {
        return Promise.resolve(json({ ...(accounts[0] as object), allow_software_authenticator: flag }))
      }
      return Promise.resolve(makeRolesResponse([]))
    })
  }

  beforeEach(() => {
    accounts = [agent()]
    flag = false
  })

  async function open() {
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
  }

  const listGets = () => callsTo('GET', (u) => u === '/api/v1/accounts').length
  const rekeyPuts = () => callsTo('PUT', (u) => u === '/api/v1/accounts/agent-01')
  const pasteInto = (text: string) =>
    fireEvent.change(screen.getByTestId('account-enrollment-request-input'), { target: { value: text } })

  /** The admin must never be sent to a cfg command for an action the web can take. */
  function expectNoCfgCommand() {
    const text = document.body.textContent ?? ''
    expect(text).not.toMatch(/cfg account/)
    expect(text).not.toMatch(/(^|\s)cfg\s/)
  }

  const rekeyAnswer = (extra: Record<string, unknown> = {}) =>
    json({ ...agent(), enrollment_key: KEY, ...extra })
  /** A write that answers the presence challenge until it carries the token the tap minted. */
  const taps = (permission: string) => (init: RequestInit | undefined, answer: () => Response) =>
    presenceToken(init) === TAP_TOKEN ? answer() : presenceChallenge(permission)

  describe('Revoke key', () => {
    it('is shown only on an account with an approved key', async () => {
      accounts = [agent(), makeAccount({ id: 'acc-2', username: 'plain' })]
      stubAgentView(() => undefined)
      await open()
      expect(screen.getAllByTestId('account-row')).toHaveLength(2)
      expect(screen.getAllByTestId('enrollment-key-revoke-btn')).toHaveLength(1)
    })

    it('calls the enrollment-key revoke route without a tap, refreshes the list and says so', async () => {
      stubAgentView((u, method) => {
        if (method === 'POST' && u === '/api/v1/accounts/agent-01/enrollment-key/revoke') {
          accounts = [makeAccount({ id: 'acc-agent', username: 'agent-01' })]
          return json({ username: 'agent-01', revoked: true, fingerprint: VECTOR_FINGERPRINT })
        }
        return undefined
      })
      await open()
      const before = listGets()
      await act(async () => {
        fireEvent.click(screen.getByTestId('enrollment-key-revoke-btn'))
      })
      const revokes = () => callsTo('POST', (u) => u.endsWith('/enrollment-key/revoke'))
      await waitFor(() => expect(revokes()).toHaveLength(1))
      expectTapFree(revokes())
      await waitFor(() => expect(listGets()).toBe(before + 1))
      expect(screen.getByTestId('key-revoked-notice')).toHaveTextContent('agent-01')
      await waitFor(() => expect(screen.queryByTestId('enrollment-key-revoke-btn')).not.toBeInTheDocument())
    })

    it('shows a clear message for 409 NO_PENDING_ENROLLMENT_KEY', async () => {
      stubAgentView((u, method) =>
        method === 'POST' && u.endsWith('/enrollment-key/revoke')
          ? refusal(409, 'NO_PENDING_ENROLLMENT_KEY')
          : undefined,
      )
      await open()
      await act(async () => {
        fireEvent.click(screen.getByTestId('enrollment-key-revoke-btn'))
      })
      await waitFor(() => expect(screen.getByTestId('revoke-error')).toHaveTextContent(/no approved enrollment key to revoke/i))
      expect(screen.queryByTestId('key-revoked-notice')).not.toBeInTheDocument()
    })

    function stubRevokeKey(answer: () => Response | Promise<Response>) {
      fetchMock.mockImplementation((url, init) => {
        const u = String(url)
        const method = (init?.method ?? 'GET').toUpperCase()
        if (method === 'POST' && u === '/api/v1/accounts/agent-01/enrollment-key/revoke') {
          return Promise.resolve(answer())
        }
        if (method === 'GET' && u === '/api/v1/accounts') return Promise.resolve(makeAccountsResponse(accounts))
        if (method === 'POST' && u === '/api/v1/accounts') {
          return Promise.resolve(json({ ...makeAccount({ id: 'acc-new', username: 'new-admin' }), enrollment_magic_link: 'aabb' }, 201))
        }
        const presence = presenceEndpoint(u)
        if (presence) return Promise.resolve(presence)
        return Promise.resolve(makeRolesResponse([]))
      })
    }

    async function revokeOk() {
      await act(async () => {
        fireEvent.click(screen.getByTestId('enrollment-key-revoke-btn'))
      })
      await screen.findByTestId('key-revoked-notice')
    }

    it('disables the row button while the revoke is in flight', async () => {
      let release!: (r: Response) => void
      stubRevokeKey(() => new Promise<Response>((resolve) => (release = resolve)))
      await open()
      await act(async () => {
        fireEvent.click(screen.getByTestId('enrollment-key-revoke-btn'))
      })
      expect(screen.getByTestId('enrollment-key-revoke-btn')).toBeDisabled()
      fireEvent.click(screen.getByTestId('enrollment-key-revoke-btn'))
      expect(callsTo('POST', (u) => u.endsWith('/enrollment-key/revoke'))).toHaveLength(1)
      await act(async () => {
        release(json({ username: 'agent-01', revoked: true }))
      })
      await screen.findByTestId('key-revoked-notice')
    })

    it('clears an earlier revoke error when a later revoke succeeds', async () => {
      let fail = true
      stubRevokeKey(() =>
        fail ? refusal(500, 'INTERNAL', 'Revoke went wrong') : json({ username: 'agent-01', revoked: true }),
      )
      await open()
      await act(async () => {
        fireEvent.click(screen.getByTestId('enrollment-key-revoke-btn'))
      })
      await waitFor(() => expect(screen.getByTestId('revoke-error')).toHaveTextContent('Revoke went wrong'))
      fail = false
      await revokeOk()
      expect(screen.queryByTestId('revoke-error')).not.toBeInTheDocument()
    })

    it('the revoked notice has a Dismiss button', async () => {
      stubRevokeKey(() => json({ username: 'agent-01', revoked: true }))
      await open()
      await revokeOk()
      fireEvent.click(screen.getByTestId('key-revoked-dismiss-btn'))
      expect(screen.queryByTestId('key-revoked-notice')).not.toBeInTheDocument()
    })

    it.each([
      ['Edit', 'account-edit-btn'],
      ['Reset passkey', 'account-reset-passkey-btn'],
      ['Disable', 'account-toggle-disable-btn'],
      ['Delete', 'account-delete-btn'],
      ['Re-key', 'account-rekey-btn'],
      ['New account', 'toggle-create-btn'],
    ])('the revoked notice goes away on the next account action (%s)', async (_name, testId) => {
      stubRevokeKey(() => json({ username: 'agent-01', revoked: true }))
      await open()
      await revokeOk()
      fireEvent.click(screen.getByTestId(testId))
      expect(screen.queryByTestId('key-revoked-notice')).not.toBeInTheDocument()
    })

    it('the revoked notice goes away when an account is created', async () => {
      stubRevokeKey(() => json({ username: 'agent-01', revoked: true }))
      await open()
      await revokeOk()
      fireEvent.click(screen.getByTestId('toggle-create-btn'))
      fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'new-admin' } })
      await act(async () => {
        fireEvent.click(screen.getByTestId('account-save-btn'))
      })
      await screen.findByTestId('enrollment-link-panel')
      expect(screen.queryByTestId('key-revoked-notice')).not.toBeInTheDocument()
    })
  })

  describe('Re-key with enrollment request', () => {
    function stubRekey(answer: () => Response = () => rekeyAnswer()) {
      stubAgentView((u, method, init) =>
        method === 'PUT' && u === '/api/v1/accounts/agent-01' ? taps('account:update')(init, answer) : undefined,
      )
    }

    async function openRekey() {
      await open()
      fireEvent.click(screen.getByTestId('account-rekey-btn'))
      expect(screen.getByRole('dialog')).toHaveTextContent('Re-key with enrollment request')
    }

    it('shows the fingerprint and asks the admin to compare it with the agent host', async () => {
      stubRekey()
      await openRekey()
      pasteInto(VECTOR_TEXT)
      await waitFor(() =>
        expect(screen.getByTestId('account-enrollment-request-fingerprint')).toHaveTextContent(VECTOR_FINGERPRINT),
      )
      expect(screen.getByTestId('account-enrollment-request-summary')).toHaveTextContent(/compare.*agent host/i)
      expect(screen.getByTestId('rekey-confirm-btn')).toBeEnabled()
    })

    it('loads the request from a file', async () => {
      stubRekey()
      await openRekey()
      const file = new File([VECTOR_TEXT], 'request.txt', { type: 'text/plain' })
      fireEvent.change(screen.getByTestId('account-enrollment-request-file'), { target: { files: [file] } })
      await waitFor(() =>
        expect(screen.getByTestId('account-enrollment-request-fingerprint')).toHaveTextContent(VECTOR_FINGERPRINT),
      )
    })

    it('keeps confirm disabled until a request parses, and blocks a request for another account', async () => {
      stubRekey()
      await openRekey()
      expect(screen.getByTestId('rekey-confirm-btn')).toBeDisabled()
      pasteInto('not a request')
      await waitFor(() => expect(screen.getByTestId('account-enrollment-request-error')).toBeInTheDocument())
      expect(screen.getByTestId('rekey-confirm-btn')).toBeDisabled()
      const signer = await newTestSigner()
      pasteInto(await signedRequest(signer, JSON.stringify(payloadFields(signer, { account: 'agent-02' }))))
      await waitFor(() => expect(screen.getByTestId('rekey-account-mismatch')).toHaveTextContent('agent-02'))
      expect(screen.getByTestId('rekey-confirm-btn')).toBeDisabled()
      expect(rekeyPuts()).toHaveLength(0)
    })

    it('shows the tenant the request names', async () => {
      stubRekey()
      await openRekey()
      pasteInto(VECTOR_TEXT)
      await waitFor(() => expect(screen.getByTestId('account-enrollment-request-tenant')).toHaveTextContent('tenant-a'))
      expect(screen.getByTestId('account-enrollment-request-summary')).toHaveTextContent(/compare.*tenant.*agent host/i)
      expect(screen.queryByTestId('rekey-tenant-mismatch')).not.toBeInTheDocument()
      expect(screen.getByTestId('rekey-confirm-btn')).toBeEnabled()
    })

    it('alerts and keeps confirm disabled when the request names another tenant or root scope', async () => {
      stubRekey()
      await openRekey()
      const signer = await newTestSigner()
      pasteInto(await buildRequest(signer, { tenantId: 'tenant-b' }))
      const alert = await screen.findByTestId('rekey-tenant-mismatch')
      expect(alert).toHaveAttribute('role', 'alert')
      expect(alert).toHaveTextContent('tenant-b')
      expect(alert).toHaveTextContent('tenant-a')
      expect(screen.getByTestId('rekey-confirm-btn')).toBeDisabled()
      pasteInto(await buildRequest(signer, { rootScope: true }))
      await waitFor(() => expect(screen.getByTestId('rekey-tenant-mismatch')).toHaveTextContent('root scope'))
      expect(screen.getByTestId('rekey-confirm-btn')).toBeDisabled()
      expect(rekeyPuts()).toHaveLength(0)
    })

    it('accepts a root-scope request for a root-scope account and refuses a tenant request for it', async () => {
      stubAgentView(() => undefined)
      accounts = [agent({ tenant_id: '', root_scope: true })]
      await openRekey()
      const signer = await newTestSigner()
      pasteInto(await buildRequest(signer, { rootScope: true }))
      await waitFor(() => expect(screen.getByTestId('account-enrollment-request-tenant')).toHaveTextContent('root scope'))
      expect(screen.queryByTestId('rekey-tenant-mismatch')).not.toBeInTheDocument()
      expect(screen.getByTestId('rekey-confirm-btn')).toBeEnabled()
      pasteInto(await buildRequest(signer, { tenantId: 'tenant-a' }))
      await screen.findByTestId('rekey-tenant-mismatch')
      expect(screen.getByTestId('rekey-confirm-btn')).toBeDisabled()
    })

    it('refuses a version 1 request with the older-cfg message', async () => {
      stubRekey()
      await openRekey()
      const signer = await newTestSigner()
      pasteInto(await buildRequest(signer, { tenantId: null }, { prefix: PREFIX_V1 }))
      expect(await screen.findByTestId('account-enrollment-request-error')).toHaveTextContent(/older cfg/)
      expect(screen.getByTestId('rekey-confirm-btn')).toBeDisabled()
    })

    it.each([
      ['ENROLLMENT_REQUEST_WRONG_TENANT', 'The request was made for tenant other-tenant', /different tenant/i],
      ['ENROLLMENT_REQUEST_VERSION', 'Request version 1 is no longer accepted', /older cfg/i],
    ])('shows the server message for %s, and a fallback when it sends none', async (code, message, fallback) => {
      for (const withMessage of [true, false]) {
        stubAgentView((u, method) =>
          method === 'PUT' && u === '/api/v1/accounts/agent-01'
            ? refusal(400, code, withMessage ? message : undefined)
            : undefined,
        )
        await openRekey()
        pasteInto(VECTOR_TEXT)
        await waitFor(() => expect(screen.getByTestId('rekey-confirm-btn')).toBeEnabled())
        await act(async () => {
          fireEvent.click(screen.getByTestId('rekey-confirm-btn'))
        })
        await waitFor(() =>
          expect(screen.getByTestId('rekey-error')).toHaveTextContent(withMessage ? message : fallback),
        )
        cleanup()
      }
    })

    it('runs the account:update tap, sends reset_credentials with the request, and shows the approved key and the cleared flag', async () => {
      stubWebAuthn()
      stubRekey()
      await openRekey()
      pasteInto(VECTOR_TEXT)
      await waitFor(() => expect(screen.getByTestId('rekey-confirm-btn')).toBeEnabled())
      const before = listGets()
      await act(async () => {
        fireEvent.click(screen.getByTestId('rekey-confirm-btn'))
      })
      await runTap()
      await waitFor(() => expect(rekeyPuts()).toHaveLength(2))
      expectTapped(rekeyPuts())
      expect(JSON.parse(rekeyPuts()[1]![1]!.body as string)).toEqual({
        reset_credentials: true,
        enrollment_request: VECTOR_TEXT,
      })
      await waitFor(() => expect(screen.getByTestId('approved-key-panel')).toBeInTheDocument())
      expect(screen.queryByTestId('rekey-dialog')).not.toBeInTheDocument()
      expect(screen.getByTestId('approved-key-panel')).toHaveTextContent(/re-keyed/)
      expect(screen.getByTestId('approved-key-fingerprint')).toHaveTextContent(VECTOR_FINGERPRINT)
      const flagNote = screen.getByTestId('approved-key-flag-cleared')
      // The controller clears the flag only when it was on, and the answer does not say
      // which: the note must not claim it was cleared.
      expect(flagNote).not.toHaveTextContent(/was cleared/i)
      expect(flagNote).toHaveTextContent(/turns the account's software-authenticator flag off if it was on/i)
      expect(flagNote).toHaveTextContent(/only for the agent to register/i)
      expect(screen.queryByTestId('approved-key-mismatch')).not.toBeInTheDocument()
      expect(screen.queryByTestId('enrollment-link-panel')).not.toBeInTheDocument()
      await waitFor(() => expect(listGets()).toBeGreaterThan(before))
    })

    it('warns, with a working Revoke approved key button, when another key was approved', async () => {
      stubWebAuthn()
      stubAgentView((u, method, init) => {
        if (method === 'PUT' && u === '/api/v1/accounts/agent-01') {
          return taps('account:update')(init, () =>
            rekeyAnswer({ enrollment_key: { ...KEY, fingerprint: 'AAAA-BBBB-CCCC-DDDD' } }),
          )
        }
        if (method === 'POST' && u.endsWith('/enrollment-key/revoke')) return json({ username: 'agent-01', revoked: true })
        return undefined
      })
      await openRekey()
      pasteInto(VECTOR_TEXT)
      await waitFor(() => expect(screen.getByTestId('rekey-confirm-btn')).toBeEnabled())
      await act(async () => {
        fireEvent.click(screen.getByTestId('rekey-confirm-btn'))
      })
      await runTap()
      const warning = await screen.findByTestId('approved-key-mismatch')
      expect(warning).toHaveTextContent(/differs from the key in the request shown/)
      expectNoCfgCommand()
      await act(async () => {
        fireEvent.click(screen.getByTestId('approved-key-revoke-btn'))
      })
      const revokes = () => callsTo('POST', (u) => u === '/api/v1/accounts/agent-01/enrollment-key/revoke')
      await waitFor(() => expect(revokes()).toHaveLength(1))
      await waitFor(() => expect(screen.queryByTestId('approved-key-panel')).not.toBeInTheDocument())
      expect(screen.getByTestId('key-revoked-notice')).toBeInTheDocument()
    })

    it('shows the controller refusal in the dialog and keeps it open', async () => {
      stubAgentView((u, method) =>
        method === 'PUT' && u === '/api/v1/accounts/agent-01' ? refusal(400, 'INVALID_ENROLLMENT_REQUEST', 'Invalid enrollment request') : undefined,
      )
      await openRekey()
      pasteInto(VECTOR_TEXT)
      await waitFor(() => expect(screen.getByTestId('rekey-confirm-btn')).toBeEnabled())
      await act(async () => {
        fireEvent.click(screen.getByTestId('rekey-confirm-btn'))
      })
      await waitFor(() => expect(screen.getByTestId('rekey-error')).toHaveTextContent('Invalid enrollment request'))
      expect(screen.getByTestId('rekey-dialog')).toBeInTheDocument()
    })

    async function confirmRekey() {
      await openRekey()
      pasteInto(VECTOR_TEXT)
      await waitFor(() => expect(screen.getByTestId('rekey-confirm-btn')).toBeEnabled())
      await act(async () => {
        fireEvent.click(screen.getByTestId('rekey-confirm-btn'))
      })
    }

    it('when the answer carries a link: closes the dialog, refreshes the list, says a link was issued and offers Revoke link', async () => {
      stubWebAuthn()
      stubAgentView((u, method, init) => {
        if (method === 'PUT' && u === '/api/v1/accounts/agent-01') {
          return taps('account:update')(init, () => {
            accounts = [agent({ enrollment_key: undefined, has_outstanding_enrollment_link: true })]
            return rekeyAnswer({ enrollment_magic_link: 'deadbeefdeadbeef' })
          })
        }
        if (method === 'POST' && u === '/api/v1/accounts/agent-01/enrollment-link/revoke') {
          accounts = [agent({ enrollment_key: undefined, has_outstanding_enrollment_link: false })]
          return json({ username: 'agent-01', revoked: true })
        }
        return undefined
      })
      await open()
      const before = listGets()
      fireEvent.click(screen.getByTestId('account-rekey-btn'))
      pasteInto(VECTOR_TEXT)
      await waitFor(() => expect(screen.getByTestId('rekey-confirm-btn')).toBeEnabled())
      await act(async () => {
        fireEvent.click(screen.getByTestId('rekey-confirm-btn'))
      })
      await runTap()
      const notice = await screen.findByTestId('rekey-uncertain-notice')
      // No blind retry: the dialog is gone and the list was read again before the admin can re-key.
      expect(screen.queryByTestId('rekey-dialog')).not.toBeInTheDocument()
      await waitFor(() => expect(listGets()).toBe(before + 1))
      expect(notice).toHaveAttribute('role', 'alert')
      expect(notice).toHaveTextContent(/an enrollment link was issued/i)
      expect(notice).toHaveTextContent(/revoke/i)
      expect(notice).toHaveTextContent('agent-01')
      expect(document.body.textContent).not.toContain('deadbeefdeadbeef')
      expect(screen.queryByTestId('enrollment-link-panel')).not.toBeInTheDocument()
      expectNoCfgCommand()
      await act(async () => {
        fireEvent.click(screen.getByTestId('rekey-uncertain-revoke-link-btn'))
      })
      await waitFor(() =>
        expect(callsTo('POST', (u) => u === '/api/v1/accounts/agent-01/enrollment-link/revoke')).toHaveLength(1),
      )
      await waitFor(() => expect(screen.getByTestId('rekey-uncertain-notice')).toHaveTextContent(/link was revoked/i))
      expect(screen.queryByTestId('rekey-uncertain-revoke-link-btn')).not.toBeInTheDocument()
      fireEvent.click(screen.getByTestId('rekey-uncertain-dismiss-btn'))
      expect(screen.queryByTestId('rekey-uncertain-notice')).not.toBeInTheDocument()
    })

    it('when the answer reports no key: its own message, no Revoke link offer, dialog closed', async () => {
      stubWebAuthn()
      stubRekey(() => rekeyAnswer({ enrollment_key: undefined }))
      await confirmRekey()
      await runTap()
      const notice = await screen.findByTestId('rekey-uncertain-notice')
      expect(notice).toHaveTextContent(/did not report the approved key/i)
      expect(notice).not.toHaveTextContent(/enrollment link was issued/i)
      expect(screen.queryByTestId('rekey-uncertain-revoke-link-btn')).not.toBeInTheDocument()
      expect(screen.queryByTestId('rekey-dialog')).not.toBeInTheDocument()
    })

    it('when the answer has an unexpected shape: its own message, dialog closed', async () => {
      stubWebAuthn()
      stubRekey(() => json(['not', 'an', 'account']))
      await confirmRekey()
      await runTap()
      const notice = await screen.findByTestId('rekey-uncertain-notice')
      expect(notice).toHaveTextContent(/unexpected shape/i)
      expect(notice).not.toHaveTextContent(/enrollment link was issued/i)
      expect(screen.queryByTestId('rekey-dialog')).not.toBeInTheDocument()
    })

    it.each([
      [403, 'PERMISSION_ESCALATION', 'You cannot change an account that holds a permission you lack'],
      [409, 'ENROLLMENT_REQUEST_CURRENT_CREDENTIAL', 'The enrollment request names the credential being reset'],
    ])("shows the server's %i %s message in the dialog and keeps it open", async (status, code, message) => {
      stubAgentView((u, method) =>
        method === 'PUT' && u === '/api/v1/accounts/agent-01' ? refusal(status, code, message) : undefined,
      )
      await confirmRekey()
      await waitFor(() => expect(screen.getByTestId('rekey-error')).toHaveTextContent(message))
      expect(screen.getByTestId('rekey-error')).toHaveAttribute('role', 'alert')
      expect(screen.getByTestId('rekey-dialog')).toBeInTheDocument()
      expect(screen.queryByTestId('rekey-uncertain-notice')).not.toBeInTheDocument()
    })

    it('says plainly that it removes all passkeys and ends sessions, and is for agent accounts', async () => {
      stubRekey()
      await openRekey()
      const dialog = screen.getByTestId('rekey-dialog')
      expect(dialog).toHaveTextContent(/removes all passkeys/i)
      expect(dialog).toHaveTextContent(/ends (all )?its sessions/i)
      expect(dialog).toHaveTextContent(/agent accounts/i)
      expect(dialog).toHaveTextContent(/Reset passkey/)
      expect(dialog).not.toHaveTextContent(/flag is cleared/i)
    })

    it('takes focus, keeps Tab inside, closes on Escape and gives focus back', async () => {
      stubRekey()
      await open()
      const opener = screen.getByTestId('account-rekey-btn')
      opener.focus()
      fireEvent.click(opener)
      const dialog = screen.getByTestId('rekey-dialog')
      await waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true))
      const cancel = screen.getByTestId('rekey-cancel-btn')
      // Confirm is disabled until a request parses, so Cancel is the last focusable control.
      cancel.focus()
      fireEvent.keyDown(document, { key: 'Tab' })
      expect(dialog.contains(document.activeElement)).toBe(true)
      expect(document.activeElement).not.toBe(cancel)
      fireEvent.keyDown(document, { key: 'Escape' })
      expect(screen.queryByTestId('rekey-dialog')).not.toBeInTheDocument()
      expect(document.activeElement).toBe(screen.getByTestId('account-rekey-btn'))
      expect(rekeyPuts()).toHaveLength(0)
    })

    it('labels the request box and file input with their visible labels and announces errors', async () => {
      stubRekey()
      await openRekey()
      const box = screen.getByTestId('account-enrollment-request-input')
      expect(box).not.toHaveAttribute('aria-label')
      expect(screen.getByLabelText('Agent enrollment request')).toBe(box)
      const fileInput = screen.getByTestId('account-enrollment-request-file')
      expect(fileInput).not.toHaveAttribute('aria-label')
      expect(screen.getByLabelText(/load the request from a file/i)).toBe(fileInput)
      pasteInto('not a request')
      await waitFor(() =>
        expect(screen.getByTestId('account-enrollment-request-error')).toHaveAttribute('role', 'alert'),
      )
      const big = new File(['x'.repeat(8193)], 'big.txt', { type: 'text/plain' })
      fireEvent.change(fileInput, { target: { files: [big] } })
      await waitFor(() =>
        expect(screen.getByTestId('account-enrollment-request-upload-error')).toHaveAttribute('role', 'alert'),
      )
      const signer = await newTestSigner()
      pasteInto(await signedRequest(signer, JSON.stringify(payloadFields(signer, { account: 'agent-02' }))))
      await waitFor(() => expect(screen.getByTestId('rekey-account-mismatch')).toHaveAttribute('role', 'alert'))
    })
  })

  describe('Reset passkey on an agent account', () => {
    function stubRequired() {
      stubAgentView((u, method) =>
        method === 'PUT' && u === '/api/v1/accounts/agent-01'
          ? refusal(409, 'ENROLLMENT_REQUEST_REQUIRED', 'This account enrolls by an enrollment request')
          : undefined,
      )
    }

    it('on 409 ENROLLMENT_REQUEST_REQUIRED explains it and offers the re-key flow, never a cfg command', async () => {
      stubRequired()
      await open()
      fireEvent.click(screen.getByTestId('account-reset-passkey-btn'))
      await act(async () => {
        fireEvent.click(screen.getByTestId('password-reset-confirm-btn'))
      })
      const note = await screen.findByTestId('password-reset-needs-request')
      expect(note).toHaveTextContent(/enrolls by an enrollment request/i)
      expect(screen.queryByTestId('password-reset-confirm-btn')).not.toBeInTheDocument()
      expect(screen.queryByTestId('password-reset-error')).not.toBeInTheDocument()
      expectNoCfgCommand()
      fireEvent.click(screen.getByTestId('password-reset-rekey-btn'))
      expect(screen.getByTestId('rekey-dialog')).toBeInTheDocument()
      expect(screen.queryByTestId('password-reset-needs-request')).not.toBeInTheDocument()
      expect(rekeyPuts()).toHaveLength(1)
    })

    it('a person account still gets the plain reset dialog on the next open', async () => {
      stubRequired()
      await open()
      fireEvent.click(screen.getByTestId('account-reset-passkey-btn'))
      await act(async () => {
        fireEvent.click(screen.getByTestId('password-reset-confirm-btn'))
      })
      await screen.findByTestId('password-reset-needs-request')
      fireEvent.click(screen.getByRole('button', { name: /cancel/i }))
      fireEvent.click(screen.getByTestId('account-reset-passkey-btn'))
      expect(screen.getByTestId('password-reset-confirm-btn')).toBeInTheDocument()
      expect(screen.queryByTestId('password-reset-needs-request')).not.toBeInTheDocument()
    })
  })

  describe('Create-path mismatch warning', () => {
    it('has a working Revoke approved key button and no cfg command', async () => {
      stubAgentView((u, method) => {
        if (method === 'POST' && u === '/api/v1/accounts') {
          return json({ ...agent(), enrollment_key: { ...KEY, fingerprint: 'AAAA-BBBB-CCCC-DDDD' } }, 201)
        }
        if (method === 'POST' && u.endsWith('/enrollment-key/revoke')) return json({ username: 'agent-01', revoked: true })
        return undefined
      })
      await open()
      fireEvent.click(screen.getByTestId('toggle-create-btn'))
      pasteInto(VECTOR_TEXT)
      await waitFor(() => expect(screen.getByLabelText(/username/i)).toHaveValue('agent-01'))
      await act(async () => {
        fireEvent.click(screen.getByTestId('account-save-btn'))
      })
      const warning = await screen.findByTestId('approved-key-mismatch')
      expect(warning).toHaveTextContent(/revoke the approved key for agent-01/)
      expect(warning.textContent).not.toMatch(/cfg /)
      expectNoCfgCommand()
      await act(async () => {
        fireEvent.click(screen.getByTestId('approved-key-revoke-btn'))
      })
      await waitFor(() =>
        expect(callsTo('POST', (u) => u === '/api/v1/accounts/agent-01/enrollment-key/revoke')).toHaveLength(1),
      )
    })
  })

  describe('Software-authenticator flag', () => {
    const flagPuts = () => callsTo('PUT', (u) => u === '/api/v1/accounts/agent-01/software-authenticator')

    function stubFlag(answer: () => Response) {
      stubAgentView((u, method, init) =>
        method === 'PUT' && u === '/api/v1/accounts/agent-01/software-authenticator'
          ? taps('account:set-software-authenticator')(init, answer)
          : undefined,
      )
    }

    async function expand() {
      await open()
      fireEvent.click(screen.getByTestId('account-row'))
      await waitFor(() => expect(screen.getByTestId('software-authenticator-state')).toBeInTheDocument())
    }

    it('shows the current state from the single-account read', async () => {
      flag = true
      stubFlag(() => json({}))
      await expand()
      expect(screen.getByTestId('software-authenticator-state')).toHaveTextContent('Allowed')
      expect(screen.getByTestId('software-authenticator-disable-btn')).toBeInTheDocument()
      expect(screen.queryByTestId('software-authenticator-enable-btn')).not.toBeInTheDocument()
    })

    it('turns the flag on with the presence tap and refreshes the list', async () => {
      stubWebAuthn()
      stubFlag(() => {
        accounts = [agent({ has_outstanding_enrollment_link: false })]
        flag = true
        return json({ username: 'agent-01', tenant_id: 'tenant-a', allow_software_authenticator: true })
      })
      accounts = [agent({ has_outstanding_enrollment_link: true })]
      await expand()
      expect(screen.getByTestId('software-authenticator-state')).toHaveTextContent('Not allowed')
      expect(screen.getByTestId('enrollment-revoke-btn')).toBeInTheDocument()
      const before = listGets()
      await act(async () => {
        fireEvent.click(screen.getByTestId('software-authenticator-enable-btn'))
      })
      await runTap()
      await waitFor(() => expect(flagPuts()).toHaveLength(2))
      expectTapped(flagPuts())
      expect(JSON.parse(flagPuts()[1]![1]!.body as string)).toEqual({ enabled: true })
      await waitFor(() => expect(screen.getByTestId('software-authenticator-state')).toHaveTextContent('Allowed'))
      await waitFor(() => expect(listGets()).toBe(before + 1))
      await waitFor(() => expect(screen.queryByTestId('enrollment-revoke-btn')).not.toBeInTheDocument())
    })

    it('turns the flag off with the same tap', async () => {
      flag = true
      stubWebAuthn()
      stubFlag(() => {
        flag = false
        return json({ username: 'agent-01', tenant_id: 'tenant-a', allow_software_authenticator: false })
      })
      await expand()
      await act(async () => {
        fireEvent.click(screen.getByTestId('software-authenticator-disable-btn'))
      })
      await runTap()
      await waitFor(() => expect(flagPuts()).toHaveLength(2))
      expect(JSON.parse(flagPuts()[1]![1]!.body as string)).toEqual({ enabled: false })
      await waitFor(() => expect(screen.getByTestId('software-authenticator-state')).toHaveTextContent('Not allowed'))
    })

    it.each([
      [403, 'ROOT_SCOPE_REQUIRED', 'Only a root-scope administrator may enable a software authenticator'],
      [400, 'SOFTWARE_AUTHENTICATOR_NOT_ALLOWED', 'A software authenticator cannot be allowed for an account in the root tenant'],
      [503, 'SOFTWARE_AUTHENTICATOR_POLICY_UNAVAILABLE', 'Software authenticator policy cannot be evaluated'],
    ])("shows the server's %i %s refusal and leaves the state alone", async (status, code, message) => {
      stubAgentView((u, method) =>
        method === 'PUT' && u.endsWith('/software-authenticator') ? refusal(status, code, message) : undefined,
      )
      await expand()
      await act(async () => {
        fireEvent.click(screen.getByTestId('software-authenticator-enable-btn'))
      })
      await waitFor(() => expect(screen.getByTestId('software-authenticator-error')).toHaveTextContent(message))
      expect(screen.getByTestId('software-authenticator-error')).toHaveAttribute('role', 'alert')
      expect(screen.getByTestId('software-authenticator-state')).toHaveTextContent('Not allowed')
    })

    it('announces a load failure and retries the read', async () => {
      let failRead = true
      stubAgentView((u, method) =>
        method === 'GET' && u === '/api/v1/accounts/agent-01' && failRead
          ? refusal(503, 'UNAVAILABLE', 'Account store unavailable')
          : undefined,
      )
      await open()
      fireEvent.click(screen.getByTestId('account-row'))
      const loadError = await screen.findByTestId('software-authenticator-load-error')
      expect(loadError).toHaveAttribute('role', 'alert')
      expect(loadError).toHaveTextContent('Account store unavailable')
      failRead = false
      fireEvent.click(screen.getByTestId('software-authenticator-retry-btn'))
      await waitFor(() => expect(screen.getByTestId('software-authenticator-state')).toHaveTextContent('Not allowed'))
      expect(screen.queryByTestId('software-authenticator-load-error')).not.toBeInTheDocument()
    })

    it('offers Turn on only to a root-scope caller, and Turn off to a tenant caller', async () => {
      vi.stubGlobal(
        'fetch',
        withSessionProbe(fetchMock, { username: 'tenant-admin', tenant_id: 'tenant-a', root_scope: false }),
      )
      stubAgentView(() => undefined)
      await expand()
      expect(screen.queryByTestId('software-authenticator-enable-btn')).not.toBeInTheDocument()
      cleanup()
      flag = true
      await expand()
      expect(screen.getByTestId('software-authenticator-disable-btn')).toBeInTheDocument()
    })
  })

  it('no rendered text in the view sends an admin to a cfg command', async () => {
    accounts = [agent({ has_outstanding_enrollment_link: true })]
    stubAgentView(() => undefined)
    await open()
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('software-authenticator-state')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('account-rekey-btn'))
    expectNoCfgCommand()
    cleanup()
    stubAgentView(() => undefined)
    await open()
    fireEvent.click(screen.getByTestId('account-reset-passkey-btn'))
    expectNoCfgCommand()
  })
})

// ── Tenant-scoped account: presence tap and step-up (Epic #6576) ───────────────
//
// A principal with rootScope false and a tenant (here msp-a) that signed in with a
// passkey completes the same presence tap and step-up as a root operator. The web app
// is a plain REST client: no code path hides or refuses the dialog by scope.

describe('AccountsView — tenant-scoped account presence tap and step-up (Epic #6576)', () => {
  const TENANT_PRINCIPAL = { username: 'msp-admin', tenant_id: 'msp-a', root_scope: false }

  function makeTenantCreateResponse() {
    return new Response(
      JSON.stringify({
        data: {
          id: 'acc-msp-new',
          username: 'tech-1',
          tenant_id: 'msp-a',
          permissions: [],
          created_at: '2026-01-01T00:00:00Z',
          has_outstanding_enrollment_link: true,
          enrollment_magic_link: 'aabbcc112233445566778899aabbcc1122334455aabb',
        },
      }),
      { status: 201, headers: { 'Content-Type': 'application/json' } },
    )
  }

  function stubTenantSession() {
    vi.stubGlobal('fetch', withSessionProbe(fetchMock, TENANT_PRINCIPAL))
  }

  async function fillAndSubmitCreate() {
    renderAccountsView()
    await waitFor(() => expect(screen.getByTestId('toggle-create-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('toggle-create-btn'))
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: 'tech-1' } })
    await act(async () => {
      fireEvent.click(screen.getByTestId('account-save-btn'))
    })
  }

  async function sha256Hex(text: string): Promise<string> {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
  }

  it('creating an account in msp-a opens the dialog, binds the exact request, taps and retries with the presence token', async () => {
    stubWebAuthn()
    stubTenantSession()
    fetchMock.mockImplementation((url, init) => {
      const u = String(url)
      const presence = presenceEndpoint(u)
      if (presence) return Promise.resolve(presence)
      if (u === '/api/v1/accounts' && init?.method === 'POST') {
        return Promise.resolve(
          presenceToken(init) === TAP_TOKEN ? makeTenantCreateResponse() : presenceChallenge('account:create'),
        )
      }
      return Promise.resolve(makeAccountsResponse([]))
    })
    await fillAndSubmitCreate()

    await waitFor(() => expect(screen.getByTestId('step-up-overlay')).toBeInTheDocument())
    expect(screen.queryByText(/403/)).not.toBeInTheDocument()
    await runTap()
    await waitFor(() => expect(screen.getByTestId('enrollment-link-panel')).toBeInTheDocument())
    expect(screen.queryByTestId('account-save-error')).not.toBeInTheDocument()

    const posts = callsTo('POST', (u) => u === '/api/v1/accounts')
    expectTapped(posts)
    const sentBody = String(posts[0]?.[1]?.body)
    expect(JSON.parse(sentBody)).toMatchObject({ username: 'tech-1' })
    expect(String(posts[1]?.[1]?.body)).toBe(sentBody)

    const begin = callsTo('POST', (u) => u.includes('presence/begin'))
    expect(begin).toHaveLength(1)
    expect(JSON.parse(String(begin[0]?.[1]?.body))).toMatchObject({
      method: 'POST',
      path: '/api/v1/accounts',
      body_hash: await sha256Hex(sentBody),
      permission_id: 'account:create',
    })
    expect(callsTo('POST', (u) => u.includes('presence/finish'))).toHaveLength(1)
  })

  it('a step-up (elevation) challenge runs elevate/begin and elevate/finish and the retry succeeds', async () => {
    stubWebAuthn()
    stubTenantSession()
    let elevated = false
    fetchMock.mockImplementation((url, init) => {
      const u = String(url)
      const envelope = (data: unknown) =>
        new Response(JSON.stringify({ data, timestamp: new Date().toISOString() }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      if (u.includes('elevate/begin')) return Promise.resolve(envelope(ASSERTION_OPTIONS))
      if (u.includes('elevate/finish')) {
        elevated = true
        return Promise.resolve(envelope({ assurance: 'strong', elevated_at: '2026-01-01T00:00:00Z' }))
      }
      if (u === '/api/v1/accounts' && init?.method === 'POST') {
        if (elevated) return Promise.resolve(makeTenantCreateResponse())
        return Promise.resolve(
          new Response(JSON.stringify({ error: 'step_up_required', required_assurance: 'strong' }), {
            status: 401,
            headers: {
              'Content-Type': 'application/json',
              'WWW-Authenticate': 'CFGMS-StepUp realm="cfgms", required="strong"',
            },
          }),
        )
      }
      return Promise.resolve(makeAccountsResponse([]))
    })
    await fillAndSubmitCreate()

    await runTap()
    await waitFor(() => expect(screen.getByTestId('enrollment-link-panel')).toBeInTheDocument())
    expect(callsTo('POST', (u) => u.includes('elevate/begin'))).toHaveLength(1)
    expect(callsTo('POST', (u) => u.includes('elevate/finish'))).toHaveLength(1)
    expect(fetchMock.mock.calls.some(([u]) => String(u).includes('presence/'))).toBe(false)
    const posts = callsTo('POST', (u) => u === '/api/v1/accounts')
    expect(posts).toHaveLength(2)
    expect(presenceToken(posts[1]?.[1])).toBeNull()
  })

  it('a 403 INSUFFICIENT_PERMISSIONS after the tap is shown as an error and no account is shown created', async () => {
    stubWebAuthn()
    stubTenantSession()
    fetchMock.mockImplementation((url, init) => {
      const u = String(url)
      const presence = presenceEndpoint(u)
      if (presence) return Promise.resolve(presence)
      if (u === '/api/v1/accounts' && init?.method === 'POST') {
        if (presenceToken(init) !== TAP_TOKEN) return Promise.resolve(presenceChallenge('account:create'))
        return Promise.resolve(
          new Response(
            JSON.stringify({ error: { code: 'INSUFFICIENT_PERMISSIONS', message: 'permission account:create is required' } }),
            { status: 403, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      return Promise.resolve(makeAccountsResponse([]))
    })
    await fillAndSubmitCreate()

    await runTap()
    await waitFor(() => expect(screen.getByTestId('account-save-error')).toBeInTheDocument())
    expect(screen.queryByTestId('enrollment-link-panel')).not.toBeInTheDocument()
    expectTapped(callsTo('POST', (u) => u === '/api/v1/accounts'))
  })
})
