// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import App from './App.tsx'
import { withSessionProbe } from './test/sessionProbe.ts'

function jsonResponse(status: number, body: unknown = {}): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', withSessionProbe(fetchMock))
})

afterEach(() => {
  vi.unstubAllGlobals()
})

/**
 * App requires a router provider; production uses BrowserRouter in main.tsx.
 * Tests use MemoryRouter so they don't depend on browser history.
 */
function renderApp() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <App />
    </MemoryRouter>,
  )
}

describe('App', () => {
  it('guards the authenticated screen: unauthenticated visit renders the login screen', async () => {
    // All data calls return 401 — no session cookie.
    // RequireAuth renders children during the probe phase, the first data call
    // 401s, and the guard falls back to the login screen (Story #2933).
    fetchMock.mockResolvedValue(jsonResponse(401))
    renderApp()
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument(),
    )
    expect(screen.queryByRole('navigation')).not.toBeInTheDocument()
  })

  it('full flow: login lands on the app shell; sign-out returns to signin', async () => {
    // Initial probe calls return 401 so the login form appears; once the user
    // logs in (via passkey ceremony) all subsequent calls return 200 (Story #2933).
    const MOCK_PASSKEY_BEGIN = {
      publicKey: {
        challenge: 'Y2hhbGxlbmdlLWJ5dGVz',
        timeout: 60000,
        rpId: 'localhost',
        allowCredentials: [],
        userVerification: 'required' as const,
      },
    }
    const toArrayBuffer = (s: string) => new TextEncoder().encode(s).buffer as ArrayBuffer
    const mockCred = {
      id: 'cred-id',
      type: 'public-key',
      rawId: toArrayBuffer('cred-id'),
      response: {
        clientDataJSON: toArrayBuffer('{"type":"webauthn.get"}'),
        authenticatorData: toArrayBuffer('auth-data'),
        signature: toArrayBuffer('sig'),
        userHandle: null,
      } as AuthenticatorAssertionResponse,
      getClientExtensionResults: () => ({} as AuthenticationExtensionsClientOutputs),
      authenticatorAttachment: null,
      toJSON: () => ({}),
    } as unknown as PublicKeyCredential
    vi.stubGlobal('navigator', { credentials: { get: vi.fn().mockResolvedValue(mockCred) } })

    let loggedIn = false
    fetchMock.mockImplementation((input) => {
      const url = String(input)
      if (url.endsWith('/api/v1/web/csrf')) {
        document.cookie = '__Host-cfgms_csrf_pre=pre-tok; path=/; Secure'
        return Promise.resolve(jsonResponse(204))
      }
      if (url.endsWith('/api/v1/web/passkey/login/begin')) {
        return Promise.resolve(jsonResponse(200, MOCK_PASSKEY_BEGIN))
      }
      if (url.endsWith('/api/v1/web/passkey/login/finish')) {
        loggedIn = true
        return Promise.resolve(
          jsonResponse(200, {
            data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: false },
          }),
        )
      }
      if (url.endsWith('/api/v1/web/logout')) {
        return Promise.resolve(jsonResponse(204))
      }
      return Promise.resolve(jsonResponse(loggedIn ? 200 : 401))
    })

    renderApp()
    // Probe resolves with 401 → signedOut → login form appears.
    await waitFor(() =>
      expect(screen.getByRole('textbox', { name: /username/i })).toBeInTheDocument(),
    )
    fireEvent.change(screen.getByRole('textbox', { name: /username/i }), {
      target: { value: 'admin@msp-a' },
    })
    fireEvent.click(screen.getByRole('button', { name: /sign in with a passkey/i }))

    await waitFor(() => expect(screen.getByRole('navigation')).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: /account menu/i }))
    expect(screen.getByText('admin@msp-a')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('menuitem', { name: /sign out/i }))

    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: /sign in with a passkey/i }),
      ).toBeInTheDocument(),
    )
    // Back at the fresh signin state — no expired banner, no invalid error.
    expect(screen.queryByText(/session expired/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/no passkey matched/i)).not.toBeInTheDocument()
  })

  it('the support-access route is reachable when signed in', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse(200, { data: {} })))
    render(
      <MemoryRouter initialEntries={['/support-access']}>
        <App />
      </MemoryRouter>,
    )
    expect(await screen.findByRole('heading', { name: 'Support access', level: 1 })).toBeInTheDocument()
    expect(screen.getByRole('navigation')).toBeInTheDocument()
  })

  it('the approvals route is reachable when signed in', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse(200, { data: [] })))
    render(
      <MemoryRouter initialEntries={['/approvals']}>
        <App />
      </MemoryRouter>,
    )
    expect(await screen.findByRole('heading', { name: 'Approvals', level: 1 })).toBeInTheDocument()
    expect(screen.getByRole('navigation')).toBeInTheDocument()
  })

  it('the api-keys route is reachable when signed in', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse(200, { data: [] })))
    render(
      <MemoryRouter initialEntries={['/api-keys']}>
        <App />
      </MemoryRouter>,
    )
    expect(await screen.findByRole('heading', { name: 'API keys', level: 1 })).toBeInTheDocument()
    expect(screen.getByRole('navigation')).toBeInTheDocument()
  })

  it('the notify-channels route is reachable when signed in (Epic #6490)', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse(200, { data: { channels: [], count: 0 } })))
    render(
      <MemoryRouter initialEntries={['/automation/notify-channels']}>
        <App />
      </MemoryRouter>,
    )
    expect(await screen.findByRole('heading', { name: 'Notify channels', level: 1 })).toBeInTheDocument()
    expect(await screen.findByTestId('channels-empty')).toBeInTheDocument()
  })

  it('the cluster route is reachable when signed in', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse(200, { nodes: [], count: 0 })))
    render(
      <MemoryRouter initialEntries={['/cluster']}>
        <App />
      </MemoryRouter>,
    )
    expect(await screen.findByRole('heading', { name: 'Cluster nodes', level: 1 })).toBeInTheDocument()
    expect(await screen.findByTestId('nodes-empty')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /^cluster nodes$/i })).toHaveAttribute('href', '/cluster')
  })

  it('the osquery route is reachable when signed in', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse(200, { data: [] })))
    render(
      <MemoryRouter initialEntries={['/osquery']}>
        <App />
      </MemoryRouter>,
    )
    expect(await screen.findByRole('heading', { name: 'Fleet query', level: 1 })).toBeInTheDocument()
    expect(screen.getByRole('navigation')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /^fleet query$/i })).toHaveAttribute('href', '/osquery')
  })

  it('the directory credentials route is reachable when signed in', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse(200, { data: { items: [] } })))
    render(
      <MemoryRouter initialEntries={['/directory/credentials']}>
        <App />
      </MemoryRouter>,
    )
    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeInTheDocument()
    expect(await screen.findByTestId('credentials-empty')).toBeInTheDocument()
  })

  it('the Hyper-V profiles route is reachable when signed in', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse(200, { data: { profiles: [] } })))
    render(
      <MemoryRouter initialEntries={['/hyperv/profiles']}>
        <App />
      </MemoryRouter>,
    )
    expect(await screen.findByRole('heading', { name: 'Hyper-V profiles', level: 1 })).toBeInTheDocument()
    expect(screen.getByRole('navigation')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /^hyper-v profiles$/i })).toHaveAttribute('href', '/hyperv/profiles')
  })

  it('a 401 on the fleet data call drops to the expired login screen', async () => {
    const MOCK_PASSKEY_BEGIN = {
      publicKey: {
        challenge: 'Y2hhbGxlbmdlLWJ5dGVz',
        timeout: 60000,
        rpId: 'localhost',
        allowCredentials: [],
        userVerification: 'required' as const,
      },
    }
    const toArrayBuffer = (s: string) => new TextEncoder().encode(s).buffer as ArrayBuffer
    const mockCred = {
      id: 'cred-id',
      type: 'public-key',
      rawId: toArrayBuffer('cred-id'),
      response: {
        clientDataJSON: toArrayBuffer('{"type":"webauthn.get"}'),
        authenticatorData: toArrayBuffer('auth-data'),
        signature: toArrayBuffer('sig'),
        userHandle: null,
      } as AuthenticatorAssertionResponse,
      getClientExtensionResults: () => ({} as AuthenticationExtensionsClientOutputs),
      authenticatorAttachment: null,
      toJSON: () => ({}),
    } as unknown as PublicKeyCredential
    vi.stubGlobal('navigator', { credentials: { get: vi.fn().mockResolvedValue(mockCred) } })

    fetchMock.mockImplementation((input) => {
      const url = String(input)
      if (url.endsWith('/api/v1/web/csrf')) {
        document.cookie = '__Host-cfgms_csrf_pre=pre-tok; path=/; Secure'
        return Promise.resolve(jsonResponse(204))
      }
      if (url.endsWith('/api/v1/web/passkey/login/begin')) {
        return Promise.resolve(jsonResponse(200, MOCK_PASSKEY_BEGIN))
      }
      if (url.endsWith('/api/v1/web/passkey/login/finish')) {
        return Promise.resolve(
          jsonResponse(200, {
            data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: false },
          }),
        )
      }
      // All other data calls return 401: probe resolves to signedOut, login form
      // appears; after explicit login the fleet call 401s again (mid-session
      // drop) and the guard shows the expired state (Story #2933, ADR-018 §4).
      return Promise.resolve(jsonResponse(401))
    })

    renderApp()
    // Probe resolves with 401 → signedOut → login form appears.
    await waitFor(() =>
      expect(screen.getByRole('textbox', { name: /username/i })).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByRole('button', { name: /sign in with a passkey/i }))

    // The fleet data call fires on mount of the authenticated screen, 401s
    // mid-session, and the guard drops back to the login screen as expired.
    await waitFor(() =>
      expect(
        screen.getByText(/session expired\. sign in again with your passkey to continue\./i),
      ).toBeInTheDocument(),
    )
    const dataCall = fetchMock.mock.calls.find((c) =>
      String(c[0]).includes('/api/v1/stewards'),
    )
    expect(dataCall).toBeDefined()
  })

  it('reaches the CLI login confirmation screen at /login/confirm as a top-level unauthenticated route', async () => {
    // A session-less visitor: the provider's session read 401s along with every other call.
    vi.stubGlobal('fetch', fetchMock)
    fetchMock.mockResolvedValue(jsonResponse(401))
    render(
      <MemoryRouter initialEntries={['/login/confirm?request_id=cli-login-abc']}>
        <App />
      </MemoryRouter>,
    )
    // No session: the screen falls back to the shared passkey login ceremony, not the
    // authenticated shell and not a 404 — confirming the route is registered.
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /sign in with a passkey/i })).toBeInTheDocument(),
    )
    expect(screen.queryByRole('navigation')).not.toBeInTheDocument()
  })
})
