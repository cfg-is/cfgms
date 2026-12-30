// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { useEffect, useState } from 'react'
import { AuthProvider, RequireAuth, useAuth } from './AuthContext.tsx'
import { apiFetch } from '../api/client.ts'

function jsonResponse(
  status: number,
  body: unknown = {},
  headers: Record<string, string> = {},
): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  })
}

/** Wraps a payload in the controller's response envelope (Server.writeResponse) — Issue #4505. */
function envelope(data: unknown): { data: unknown; timestamp: string } {
  return { data, timestamp: '2026-10-02T00:00:00Z' }
}

// ── WebAuthn test helpers ────────────────────────────────────────────────────

const MOCK_PASSKEY_BEGIN_OPTIONS = {
  publicKey: {
    challenge: 'Y2hhbGxlbmdlLWJ5dGVz',
    timeout: 60000,
    rpId: 'localhost',
    allowCredentials: [],
    userVerification: 'required' as const,
  },
}

function makePublicKeyCredential(id = 'cred-id-b64u'): PublicKeyCredential {
  const toArrayBuffer = (s: string) => new TextEncoder().encode(s).buffer as ArrayBuffer
  return {
    id,
    type: 'public-key',
    rawId: toArrayBuffer(id),
    response: {
      clientDataJSON: toArrayBuffer('{"type":"webauthn.get"}'),
      authenticatorData: toArrayBuffer('authenticator-data'),
      signature: toArrayBuffer('signature'),
      userHandle: null,
    } as AuthenticatorAssertionResponse,
    getClientExtensionResults: () => ({} as AuthenticationExtensionsClientOutputs),
    authenticatorAttachment: null,
    toJSON: () => ({}),
  } as unknown as PublicKeyCredential
}

// ── Probe component ──────────────────────────────────────────────────────────

/** Probe component exposing auth state + actions to the tests. */
function Probe() {
  const auth = useAuth()
  const [logoutResult, setLogoutResult] = useState('')
  return (
    <div>
      <output data-testid="status">{auth.status}</output>
      <output data-testid="logout-result">{logoutResult}</output>
      <output data-testid="principal">{auth.principal?.username ?? ''}</output>
      <output data-testid="tenantId">{auth.principal?.tenantId ?? ''}</output>
      <button onClick={() => void auth.login('admin@msp-a')}>
        do-login
      </button>
      <button onClick={() => void auth.logout().then((ended) => setLogoutResult(String(ended)))}>
        do-logout
      </button>
    </div>
  )
}

/**
 * Simulates a protected route: renders PROTECTED-CONTENT and fires a single
 * apiFetch on mount so the session probe can resolve (Story #2933).
 */
function DataCallChild() {
  useEffect(() => {
    void apiFetch('/api/v1/stewards')
  }, [])
  return <div>PROTECTED-CONTENT</div>
}

// ── Fetch + WebAuthn mocks ───────────────────────────────────────────────────

const fetchMock = vi.fn<typeof fetch>()

/**
 * Mock the full passkey login ceremony endpoints for a given finish outcome.
 * Also stubs navigator.credentials.get with a synthetic public-key credential.
 * finishBody must include data.username so the principal is set correctly.
 */
function mockPasskeyLoginEndpoints(
  finishStatus: number,
  finishBody: unknown = {},
  answerLogout: () => Promise<Response> = () => Promise.resolve(jsonResponse(204)),
) {
  vi.stubGlobal('navigator', {
    credentials: { get: vi.fn().mockResolvedValue(makePublicKeyCredential()) },
  })
  fetchMock.mockImplementation((input) => {
    const url = String(input)
    if (url.endsWith('/api/v1/web/csrf')) {
      document.cookie = '__Host-cfgms_csrf_pre=pre-tok; path=/; Secure'
      return Promise.resolve(jsonResponse(204))
    }
    if (url.endsWith('/api/v1/web/passkey/login/begin')) {
      return Promise.resolve(jsonResponse(200, envelope(MOCK_PASSKEY_BEGIN_OPTIONS)))
    }
    if (url.endsWith('/api/v1/web/passkey/login/finish')) {
      return Promise.resolve(jsonResponse(finishStatus, finishBody))
    }
    if (url.endsWith('/api/v1/web/logout')) {
      return answerLogout()
    }
    return Promise.resolve(jsonResponse(200))
  })
}

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
  window.localStorage.clear()
  window.sessionStorage.clear()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('AuthProvider login abort', () => {
  it('an aborted ceremony passes the signal to credentials.get and ends signedOut, not invalid', async () => {
    mockPasskeyLoginEndpoints(200)
    const controller = new AbortController()
    let seen: AbortSignal | undefined
    vi.stubGlobal('navigator', {
      credentials: {
        get: vi.fn((opts: CredentialRequestOptions) => {
          seen = opts.signal as AbortSignal
          return new Promise((_, reject) => {
            seen?.addEventListener('abort', () => reject(new DOMException('x', 'AbortError')))
          })
        }),
      },
    })
    let result: boolean | undefined
    function Harness() {
      const auth = useAuth()
      return (
        <>
          <output data-testid="status">{auth.status}</output>
          <button onClick={() => void auth.login('u', controller.signal).then((r) => (result = r))}>
            go
          </button>
        </>
      )
    }
    render(
      <AuthProvider>
        <Harness />
      </AuthProvider>,
    )
    act(() => screen.getByText('go').click())
    await waitFor(() => expect(seen).toBe(controller.signal))
    act(() => controller.abort())
    await waitFor(() => expect(result).toBe(false))
    expect(screen.getByTestId('status')).toHaveTextContent('signedOut')
  })
})

describe('AuthProvider state transitions', () => {
  it('starts signed out', () => {
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    expect(screen.getByTestId('status')).toHaveTextContent('signedOut')
  })

  it('login success → signedIn with the principal username', async () => {
    mockPasskeyLoginEndpoints(200, {
      data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: false },
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('signedIn'),
    )
    expect(screen.getByTestId('principal')).toHaveTextContent('admin@msp-a')
  })

  it('login success stores the response tenantId on the principal (Issue #2919)', async () => {
    // The finish response's data.tenant_id is the sole source of principal.tenantId,
    // which AppShell forwards to TenantScopeProvider rootPath — the tenant-subtree
    // boundary. A tenant-scoped account must land on its own path, not root.
    mockPasskeyLoginEndpoints(200, {
      data: { ok: true, username: 'admin@msp-a', tenant_id: 'msp-a', root_scope: false },
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('signedIn'),
    )
    expect(screen.getByTestId('tenantId')).toHaveTextContent('msp-a')
  })

  it('a root-scoped login (empty tenant_id) leaves principal.tenantId empty (Issue #2919)', async () => {
    // A root-scoped grant carries an empty tenant_id; principal.tenantId must stay
    // '' so TenantScopeProvider initialises at root rather than a spurious subtree.
    mockPasskeyLoginEndpoints(200, {
      data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: true },
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('signedIn'),
    )
    expect(screen.getByTestId('principal')).toHaveTextContent('admin@msp-a')
    expect(screen.getByTestId('tenantId')).toBeEmptyDOMElement()
  })

  it('login failure → invalid, not signed in, not expired', async () => {
    // credentials.get() throws NotAllowedError (user has no matching passkey).
    vi.stubGlobal('navigator', {
      credentials: {
        get: vi.fn().mockRejectedValue(new DOMException('No passkey', 'NotAllowedError')),
      },
    })
    fetchMock.mockImplementation((input) => {
      const url = String(input)
      if (url.endsWith('/api/v1/web/csrf')) {
        document.cookie = '__Host-cfgms_csrf_pre=pre-tok; path=/; Secure'
        return Promise.resolve(jsonResponse(204))
      }
      if (url.endsWith('/api/v1/web/passkey/login/begin')) {
        return Promise.resolve(jsonResponse(200, envelope(MOCK_PASSKEY_BEGIN_OPTIONS)))
      }
      return Promise.resolve(jsonResponse(200))
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('invalid'),
    )
    expect(screen.getByTestId('principal')).toHaveTextContent('')
  })

  /** Without a session: the read on mount answers 401, so its result cannot replace the login's. */
  function withoutSession() {
    const answer = fetchMock.getMockImplementation()!
    fetchMock.mockImplementation((input, init) =>
      String(input).endsWith('/api/v1/web/session')
        ? Promise.resolve(jsonResponse(401))
        : answer(input, init),
    )
  }

  it.each([
    ['begin', 'CHANGES_PAUSED', 'paused'],
    ['finish', 'CHANGES_PAUSED', 'paused'],
    ['begin', 'SERVICE_UNAVAILABLE', 'invalid'],
    ['finish', 'SERVICE_UNAVAILABLE', 'invalid'],
  ])('login whose %s answers 503 %s → %s', async (step, code, status) => {
    mockPasskeyLoginEndpoints(200)
    withoutSession()
    const answerLogin = fetchMock.getMockImplementation()!
    fetchMock.mockImplementation((input, init) =>
      String(input).endsWith(`/api/v1/web/passkey/login/${step}`)
        ? Promise.resolve(jsonResponse(503, { error: { code } }))
        : answerLogin(input, init),
    )
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent(status))
    expect(screen.getByTestId('principal')).toHaveTextContent('')
  })

  it('a login after the pause signs in', async () => {
    mockPasskeyLoginEndpoints(503, { error: { code: 'CHANGES_PAUSED' } })
    withoutSession()
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent('paused'))
    mockPasskeyLoginEndpoints(200, {
      data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: false },
    })
    act(() => screen.getByText('do-login').click())
    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent('signedIn'))
    expect(screen.getByTestId('principal')).toHaveTextContent('admin@msp-a')
  })

  it('a plain 401 (no step-up header) after sign-in → expired', async () => {
    mockPasskeyLoginEndpoints(200, {
      data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: false },
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('signedIn'),
    )

    // Any later cookie-authenticated call that 401s drops the session.
    fetchMock.mockResolvedValue(jsonResponse(401))
    const { apiFetch } = await import('../api/client.ts')
    await act(async () => {
      await apiFetch('/api/v1/stewards')
    })
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('expired'),
    )
    expect(screen.getByTestId('principal')).toHaveTextContent('')
  })

  it('logout calls the endpoint and returns to signedOut', async () => {
    mockPasskeyLoginEndpoints(200, {
      data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: false },
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('signedIn'),
    )
    act(() => screen.getByText('do-logout').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('signedOut'),
    )
    const logoutCall = fetchMock.mock.calls.find((c) =>
      String(c[0]).endsWith('/api/v1/web/logout'),
    )
    expect(logoutCall).toBeDefined()
    expect(logoutCall?.[1]?.method).toBe('POST')
  })

  /** Signs in with a stored expiry, then clicks do-logout against answerLogout. */
  async function signInThenLogout(answerLogout: () => Promise<Response>) {
    mockPasskeyLoginEndpoints(
      200,
      {
        data: {
          ok: true,
          username: 'admin@msp-a',
          tenant_id: '',
          root_scope: false,
          expires_at: new Date(Date.now() + 3_600_000).toISOString(),
        },
      },
      answerLogout,
    )
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent('signedIn'))
    act(() => screen.getByText('do-logout').click())
    await waitFor(() => expect(screen.getByTestId('logout-result')).not.toBeEmptyDOMElement())
  }

  it.each([200, 401])('logout answered %i ends signedOut, not expired', async (status) => {
    await signInThenLogout(() => Promise.resolve(jsonResponse(status)))
    expect(screen.getByTestId('logout-result')).toHaveTextContent('true')
    expect(screen.getByTestId('status')).toHaveTextContent('signedOut')
    expect(screen.getByTestId('principal')).toHaveTextContent('')
    expect(window.sessionStorage.getItem('cfgms.session.expiresAt')).toBeNull()
  })

  it('a logout refused while changes are paused keeps the session signed in', async () => {
    await signInThenLogout(() => Promise.resolve(jsonResponse(503, { error: { code: 'CHANGES_PAUSED' } })))
    expect(screen.getByTestId('logout-result')).toHaveTextContent('false')
    expect(screen.getByTestId('status')).toHaveTextContent('signedIn')
    expect(screen.getByTestId('principal')).toHaveTextContent('admin@msp-a')
    expect(window.sessionStorage.getItem('cfgms.session.expiresAt')).not.toBeNull()
  })

  it('a logout sent again after a refusal signs out', async () => {
    let answer = jsonResponse(503, { error: { code: 'CHANGES_PAUSED' } })
    await signInThenLogout(() => Promise.resolve(answer))
    expect(screen.getByTestId('status')).toHaveTextContent('signedIn')
    answer = jsonResponse(200)
    act(() => screen.getByText('do-logout').click())
    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent('signedOut'))
    expect(
      fetchMock.mock.calls.filter((c) => String(c[0]).endsWith('/api/v1/web/logout')),
    ).toHaveLength(2)
  })

  it('never writes auth state to localStorage or sessionStorage', async () => {
    mockPasskeyLoginEndpoints(200, {
      data: {
        ok: true,
        username: 'admin@msp-a',
        tenant_id: '',
        root_scope: false,
        expires_at: new Date(Date.now() + 3_600_000).toISOString(),
      },
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('signedIn'),
    )
    expect(window.localStorage.length).toBe(0)
    // Only the non-secret session expiry may be persisted (Story #4597).
    expect(Object.keys(window.sessionStorage)).toEqual(['cfgms.session.expiresAt'])
  })

  it('login stores expires_at on the principal and in sessionStorage (Story #4597)', async () => {
    const expiry = Date.now() + 3_600_000
    mockPasskeyLoginEndpoints(200, {
      data: {
        ok: true,
        username: 'admin@msp-a',
        tenant_id: '',
        root_scope: false,
        expires_at: new Date(expiry).toISOString(),
      },
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent('signedIn'))
    expect(Number(window.sessionStorage.getItem('cfgms.session.expiresAt'))).toBe(expiry)
  })

  it('logout clears the stored expiry (Story #4597)', async () => {
    mockPasskeyLoginEndpoints(200, {
      data: {
        ok: true,
        username: 'a',
        tenant_id: '',
        root_scope: false,
        expires_at: new Date(Date.now() + 3_600_000).toISOString(),
      },
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent('signedIn'))
    expect(window.sessionStorage.getItem('cfgms.session.expiresAt')).not.toBeNull()
    act(() => screen.getByText('do-logout').click())
    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent('signedOut'))
    expect(window.sessionStorage.getItem('cfgms.session.expiresAt')).toBeNull()
  })
})

describe('AuthProvider — step-up (Story #2786)', () => {
  const MOCK_BEGIN_OPTIONS = {
    publicKey: {
      challenge: 'Y2hhbGxlbmdlLWJ5dGVz',
      timeout: 60000,
      rpId: 'localhost',
      allowCredentials: [],
      userVerification: 'required' as const,
    },
  }

  it('CFGMS-StepUp 401 shows the step-up modal, NOT the sign-in screen', async () => {
    vi.stubGlobal('navigator', {
      credentials: { get: vi.fn().mockResolvedValue(makePublicKeyCredential()) },
    })
    // presence/begin returns valid options so the modal reaches 'waiting' state.
    fetchMock.mockImplementation((input) => {
      const url = String(input)
      if (url.endsWith('/api/v1/web/csrf')) {
        document.cookie = '__Host-cfgms_csrf_pre=pre-tok; path=/; Secure'
        return Promise.resolve(jsonResponse(204))
      }
      if (url.endsWith('/api/v1/web/passkey/login/begin')) {
        return Promise.resolve(jsonResponse(200, envelope(MOCK_PASSKEY_BEGIN_OPTIONS)))
      }
      if (url.endsWith('/api/v1/web/passkey/login/finish')) {
        return Promise.resolve(
          jsonResponse(200, {
            data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: false },
          }),
        )
      }
      if (url.includes('presence/begin')) {
        return Promise.resolve(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
      }
      // The API call that triggers step-up.
      return Promise.resolve(
        jsonResponse(401, { error: 'step_up_required' }, {
          'WWW-Authenticate': 'CFGMS-StepUp realm="cfgms", required="strong", presence="required"',
        }),
      )
    })

    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )

    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('signedIn'),
    )

    const { apiFetch } = await import('../api/client.ts')
    // Fire the step-up 401 without awaiting — the listener promise holds it
    // open until the modal is dismissed. Do NOT use void act(async () => ...)
    // here: calling act() without await defers React state updates until after
    // the test frame, so waitFor never sees setStepUpState flush.
    void apiFetch('/api/v1/modules/approvals/cfgms:test:1.0.0:AAAA/approve', {
      method: 'POST',
    })

    // Modal overlay must appear; waitFor flushes state updates on each retry.
    await waitFor(() =>
      expect(screen.getByTestId('step-up-overlay')).toBeInTheDocument(),
    )
    // Auth status must remain signedIn (not expired, not signedOut).
    expect(screen.getByTestId('status')).toHaveTextContent('signedIn')
    // No "Sign in" button — the login screen must NOT be shown.
    expect(screen.queryByRole('button', { name: /sign in/i })).not.toBeInTheDocument()

    // Dismiss the modal to resolve the listener promise and prevent a dangling
    // Promise from contaminating later tests in this file.
    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    act(() => screen.getByTestId('step-up-cancel-btn').click())
    await waitFor(() =>
      expect(screen.queryByTestId('step-up-overlay')).not.toBeInTheDocument(),
    )
  })

  it('plain 401 (no CFGMS-StepUp header) still triggers session-expired — regression', async () => {
    mockPasskeyLoginEndpoints(200, {
      data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: false },
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('signedIn'),
    )

    fetchMock.mockResolvedValue(jsonResponse(401))
    const { apiFetch } = await import('../api/client.ts')
    await act(async () => {
      await apiFetch('/api/v1/stewards')
    })

    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('expired'),
    )
    // No step-up modal should appear.
    expect(screen.queryByTestId('step-up-overlay')).not.toBeInTheDocument()
  })

  it('cancelling the step-up modal leaves auth status signedIn', async () => {
    vi.stubGlobal('navigator', {
      credentials: { get: vi.fn().mockResolvedValue(makePublicKeyCredential()) },
    })
    fetchMock.mockImplementation((input) => {
      const url = String(input)
      if (url.endsWith('/api/v1/web/csrf')) {
        document.cookie = '__Host-cfgms_csrf_pre=pre-tok; path=/; Secure'
        return Promise.resolve(jsonResponse(204))
      }
      if (url.endsWith('/api/v1/web/passkey/login/begin')) {
        return Promise.resolve(jsonResponse(200, envelope(MOCK_PASSKEY_BEGIN_OPTIONS)))
      }
      if (url.endsWith('/api/v1/web/passkey/login/finish')) {
        return Promise.resolve(
          jsonResponse(200, {
            data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: false },
          }),
        )
      }
      if (url.includes('presence/begin')) {
        return Promise.resolve(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
      }
      return Promise.resolve(
        jsonResponse(401, { error: 'step_up_required' }, {
          'WWW-Authenticate': 'CFGMS-StepUp realm="cfgms", required="strong", presence="required"',
        }),
      )
    })

    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )

    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('signedIn'),
    )

    const { apiFetch } = await import('../api/client.ts')
    void apiFetch('/api/v1/modules/approvals/cfgms:test:1.0.0:AAAA/approve', {
      method: 'POST',
    })

    // Wait for modal with Cancel button enabled (waiting state).
    await waitFor(() => screen.getByTestId('step-up-verify-btn'))

    // Click Cancel.
    act(() => screen.getByTestId('step-up-cancel-btn').click())

    // Modal must close.
    await waitFor(() =>
      expect(screen.queryByTestId('step-up-overlay')).not.toBeInTheDocument(),
    )
    // Auth must stay signedIn.
    expect(screen.getByTestId('status')).toHaveTextContent('signedIn')
    expect(screen.getByTestId('principal')).toHaveTextContent('admin@msp-a')
  })
})

describe('AuthProvider — step-up replay with no answer', () => {
  it('makes apiFetch reject with the network error when the modal is closed', async () => {
    const lost = new TypeError('Failed to fetch')
    let calls = 0
    vi.stubGlobal('navigator', {
      credentials: { get: vi.fn().mockResolvedValue(makePublicKeyCredential()) },
    })
    fetchMock.mockImplementation((input) => {
      const url = String(input)
      if (url.includes('presence/begin')) {
        return Promise.resolve(jsonResponse(200, envelope({ publicKey: { challenge: 'Y2g', allowCredentials: [] } })))
      }
      if (url.includes('presence/finish')) {
        return Promise.resolve(jsonResponse(200, envelope({ presence_token: 't' })))
      }
      if (url !== '/api/v1/thing') return Promise.resolve(jsonResponse(200))
      if (++calls > 1) return Promise.reject(lost)
      return Promise.resolve(
        jsonResponse(401, {}, {
          'WWW-Authenticate': 'CFGMS-StepUp realm="cfgms", required="strong", presence="required"',
        }),
      )
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )

    const request = apiFetch('/api/v1/thing', { method: 'POST' })
    const outcome = expect(request).rejects.toBe(lost)
    const verify = await screen.findByTestId('step-up-verify-btn')
    act(() => verify.click())
    await screen.findByTestId('step-up-error')
    act(() => screen.getByTestId('step-up-cancel-btn').click())

    await outcome
    expect(screen.queryByTestId('step-up-overlay')).not.toBeInTheDocument()
  })
})

describe('AuthProvider — tenant crossing (Story #4723)', () => {
  const crossingHeaders = { 'WWW-Authenticate': 'CFGMS-StepUp realm="cfgms", required="tenant-crossing"' }
  const challengeBody = {
    error: 'tenant_crossing_required',
    required_assurance: 'tenant-crossing',
    break_glass_endpoint: '/api/v1/tenants/msp-a/break-glass',
    reason_categories: ['account_recovery', 'security_incident', 'legal_request', 'billing_dispute'],
  }

  async function signInAndChallenge(readsAfterGrant: Response) {
    let reads = 0
    mockPasskeyLoginEndpoints(200, {
      data: { ok: true, username: 'root-op', tenant_id: '', root_scope: true },
    })
    const loginImpl = fetchMock.getMockImplementation()!
    fetchMock.mockImplementation((input, init) => {
      const url = String(input)
      if (url.endsWith('/api/v1/tenants')) return Promise.resolve(jsonResponse(200, { data: [] }))
      if (url.endsWith('/api/v1/tenants/msp-a/break-glass')) {
        return Promise.resolve(
          jsonResponse(201, { data: { id: 'c-1', tenant_id: 'msp-a', kind: 'break_glass', approval_state: 'approved' } }),
        )
      }
      if (url.endsWith('/api/v1/tenants/msp-a/stewards')) {
        reads++
        return Promise.resolve(reads === 1 ? jsonResponse(401, challengeBody, crossingHeaders) : readsAfterGrant)
      }
      return loginImpl(input, init)
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent('signedIn'))
    return apiFetch('/api/v1/tenants/msp-a/stewards')
  }

  it('a crossing 401 opens the crossing prompt, not the passkey modal, and a granted crossing retries the request', async () => {
    const pending = signInAndChallenge(jsonResponse(200, { data: ['steward-1'] }))
    await waitFor(() => expect(screen.getByTestId('crossing-prompt')).toBeInTheDocument())
    expect(screen.queryByTestId('step-up-overlay')).not.toBeInTheDocument()
    expect(screen.getByTestId('status')).toHaveTextContent('signedIn')

    fireEvent.change(screen.getByTestId('crossing-reason'), { target: { value: 'account_recovery' } })
    fireEvent.change(screen.getByTestId('crossing-justification'), {
      target: { value: 'MSP owner lost both passkeys' },
    })
    fireEvent.click(screen.getByTestId('crossing-submit-btn'))

    const response = await pending
    expect(response.status).toBe(200)
    expect(await response.json()).toEqual({ data: ['steward-1'] })
    await waitFor(() => expect(screen.queryByTestId('crossing-prompt')).not.toBeInTheDocument())
  })

  it('a still-failing retry returns that response without re-prompting', async () => {
    const pending = signInAndChallenge(jsonResponse(401, challengeBody, crossingHeaders))
    await waitFor(() => screen.getByTestId('crossing-prompt'))
    fireEvent.change(screen.getByTestId('crossing-reason'), { target: { value: 'legal_request' } })
    fireEvent.change(screen.getByTestId('crossing-justification'), { target: { value: 'court order 2026-114' } })
    fireEvent.click(screen.getByTestId('crossing-submit-btn'))
    const response = await pending
    expect(response.status).toBe(401)
    await waitFor(() => expect(screen.queryByTestId('crossing-prompt')).not.toBeInTheDocument())
    expect(screen.getByTestId('status')).toHaveTextContent('signedIn')
  })

  it('cancelling the prompt returns the original 401 and stays signed in', async () => {
    const pending = signInAndChallenge(jsonResponse(200, {}))
    await waitFor(() => screen.getByTestId('crossing-prompt'))
    fireEvent.click(screen.getByTestId('crossing-cancel-btn'))
    const response = await pending
    expect(response.status).toBe(401)
    await waitFor(() => expect(screen.queryByTestId('crossing-prompt')).not.toBeInTheDocument())
    expect(screen.getByTestId('status')).toHaveTextContent('signedIn')
  })
})

describe('RequireAuth route guard', () => {
  it('renders children on initial mount (probe phase — not the login screen)', () => {
    // On fresh load (probing=true, signedOut), RequireAuth renders children so
    // the route's data call can act as the session probe (Story #2933).
    render(
      <AuthProvider>
        <RequireAuth>
          <div>PROTECTED-CONTENT</div>
        </RequireAuth>
      </AuthProvider>,
    )
    expect(screen.getByText('PROTECTED-CONTENT')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /sign in/i })).not.toBeInTheDocument()
  })

  it('shows login screen after the initial data call 401s (probe resolved unauthenticated)', async () => {
    fetchMock.mockResolvedValue(jsonResponse(401))
    render(
      <AuthProvider>
        <RequireAuth>
          <DataCallChild />
        </RequireAuth>
      </AuthProvider>,
    )
    // Children render during probe phase.
    expect(screen.getByText('PROTECTED-CONTENT')).toBeInTheDocument()
    // After the 401 resolves the probe, the login screen appears.
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument(),
    )
    expect(screen.queryByText('PROTECTED-CONTENT')).not.toBeInTheDocument()
  })

  it('renders protected content once signed in via explicit login', async () => {
    mockPasskeyLoginEndpoints(200, {
      data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: false },
    })
    render(
      <AuthProvider>
        <Probe />
        <RequireAuth>
          <div>PROTECTED-CONTENT</div>
        </RequireAuth>
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByText('PROTECTED-CONTENT')).toBeInTheDocument(),
    )
  })

  it('shows login screen immediately for invalid status (failed login attempt)', async () => {
    vi.stubGlobal('navigator', {
      credentials: {
        get: vi.fn().mockRejectedValue(new DOMException('No passkey', 'NotAllowedError')),
      },
    })
    fetchMock.mockImplementation((input) => {
      const url = String(input)
      if (url.endsWith('/api/v1/web/csrf')) {
        document.cookie = '__Host-cfgms_csrf_pre=pre-tok; path=/; Secure'
        return Promise.resolve(jsonResponse(204))
      }
      if (url.endsWith('/api/v1/web/passkey/login/begin')) {
        return Promise.resolve(jsonResponse(200, envelope(MOCK_PASSKEY_BEGIN_OPTIONS)))
      }
      return Promise.resolve(jsonResponse(200))
    })
    render(
      <AuthProvider>
        <Probe />
        <RequireAuth>
          <div>PROTECTED-CONTENT</div>
        </RequireAuth>
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('invalid'),
    )
    expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument()
    expect(screen.queryByText('PROTECTED-CONTENT')).not.toBeInTheDocument()
  })

  it('shows login screen immediately for expired status (mid-session 401)', async () => {
    mockPasskeyLoginEndpoints(200, {
      data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: false },
    })
    render(
      <AuthProvider>
        <Probe />
        <RequireAuth>
          <div>PROTECTED-CONTENT</div>
        </RequireAuth>
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('signedIn'),
    )

    fetchMock.mockResolvedValue(jsonResponse(401))
    const { apiFetch: af } = await import('../api/client.ts')
    await act(async () => {
      await af('/api/v1/stewards')
    })
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument(),
    )
    expect(screen.getByTestId('status')).toHaveTextContent('expired')
    expect(screen.queryByText('PROTECTED-CONTENT')).not.toBeInTheDocument()
  })
})

/** Exposes the full restored principal (not only username/tenant) to the tests. */
function PrincipalProbe() {
  const auth = useAuth()
  return (
    <div>
      <output data-testid="status">{auth.status}</output>
      <output data-testid="username">{auth.principal?.username ?? 'null'}</output>
      <output data-testid="tenantId">{auth.principal === null ? 'null' : `[${auth.principal.tenantId}]`}</output>
      <output data-testid="rootScope">{auth.principal === null ? 'null' : String(auth.principal.rootScope)}</output>
      <output data-testid="principalExpiresAt">{auth.principal?.expiresAt ?? 'null'}</output>
      <output data-testid="expiresAt">{auth.expiresAt ?? 'null'}</output>
      <output data-testid="probing">{String(auth.probing)}</output>
    </div>
  )
}

/** Routes GET /api/v1/web/session to `session`; every other request answers 200 `{}`. */
function mockSessionEndpoint(session: () => Response) {
  fetchMock.mockImplementation((input) =>
    Promise.resolve(String(input) === '/api/v1/web/session' ? session() : jsonResponse(200)),
  )
}

describe('AuthProvider — session probe (Story #2933)', () => {
  it('initial mount with successful data call → signedIn (valid session cookie)', async () => {
    mockSessionEndpoint(() =>
      jsonResponse(200, envelope({ ok: true, username: 'admin@msp-a', tenant_id: 'msp-a', root_scope: false })),
    )
    render(
      <AuthProvider>
        <Probe />
        <RequireAuth>
          <DataCallChild />
        </RequireAuth>
      </AuthProvider>,
    )
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('signedIn'),
    )
  })

  it('initial mount with 401 data call → signedOut, not expired (no session cookie)', async () => {
    fetchMock.mockResolvedValue(jsonResponse(401))
    render(
      <AuthProvider>
        <Probe />
        <RequireAuth>
          <DataCallChild />
        </RequireAuth>
      </AuthProvider>,
    )
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument(),
    )
    // Must be signedOut (first-load semantics), not expired (mid-session semantics).
    expect(screen.getByTestId('status')).toHaveTextContent('signedOut')
    expect(screen.getByTestId('status').textContent).toBe('signedOut')
  })

  it('explicit failed login → invalid immediately (regression: not via probe path)', async () => {
    vi.stubGlobal('navigator', {
      credentials: {
        get: vi.fn().mockRejectedValue(new DOMException('No passkey', 'NotAllowedError')),
      },
    })
    fetchMock.mockImplementation((input) => {
      const url = String(input)
      if (url.endsWith('/api/v1/web/csrf')) {
        document.cookie = '__Host-cfgms_csrf_pre=pre-tok; path=/; Secure'
        return Promise.resolve(jsonResponse(204))
      }
      if (url.endsWith('/api/v1/web/passkey/login/begin')) {
        return Promise.resolve(jsonResponse(200, envelope(MOCK_PASSKEY_BEGIN_OPTIONS)))
      }
      return Promise.resolve(jsonResponse(200))
    })
    render(
      <AuthProvider>
        <Probe />
        <RequireAuth>
          <div>PROTECTED-CONTENT</div>
        </RequireAuth>
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('invalid'),
    )
    expect(screen.queryByTestId('status')?.textContent).toBe('invalid')
  })
})

describe('AuthProvider — principal restore on mount (Issue #6473)', () => {
  const expiresIso = '2099-01-01T00:00:00Z'

  it('restores username, tenantId, rootScope and expiresAt from the session endpoint without login()', async () => {
    mockSessionEndpoint(() =>
      jsonResponse(
        200,
        envelope({ ok: true, username: 'msp-user', tenant_id: 'msp-a', root_scope: false, expires_at: expiresIso }),
      ),
    )
    render(
      <AuthProvider>
        <PrincipalProbe />
      </AuthProvider>,
    )

    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent('signedIn'))
    const expectedMs = String(Date.parse(expiresIso))
    expect(screen.getByTestId('username')).toHaveTextContent('msp-user')
    expect(screen.getByTestId('tenantId')).toHaveTextContent('[msp-a]')
    expect(screen.getByTestId('rootScope')).toHaveTextContent('false')
    expect(screen.getByTestId('principalExpiresAt')).toHaveTextContent(expectedMs)
    expect(screen.getByTestId('expiresAt')).toHaveTextContent(expectedMs)
    expect(screen.getByTestId('probing')).toHaveTextContent('false')
    expect(window.sessionStorage.getItem('cfgms.session.expiresAt')).toBe(expectedMs)

    // Restored by the session read alone: no login ceremony endpoint was touched.
    const paths = fetchMock.mock.calls.map(([input]) => String(input))
    expect(paths).toContain('/api/v1/web/session')
    expect(paths.some((p) => p.includes('/passkey/login/'))).toBe(false)
  })

  it('restores a root-scope principal as root, from what the server returned', async () => {
    mockSessionEndpoint(() =>
      jsonResponse(200, envelope({ ok: true, username: 'root-op', tenant_id: 'root', root_scope: true, expires_at: expiresIso })),
    )
    render(
      <AuthProvider>
        <PrincipalProbe />
      </AuthProvider>,
    )
    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent('signedIn'))
    expect(screen.getByTestId('tenantId')).toHaveTextContent('[root]')
    expect(screen.getByTestId('rootScope')).toHaveTextContent('true')
  })

  it('a 401 from the endpoint leaves principal null and status not signedIn', async () => {
    mockSessionEndpoint(() => jsonResponse(401, { error: { code: 'MISSING_API_KEY' } }))
    render(
      <AuthProvider>
        <PrincipalProbe />
      </AuthProvider>,
    )
    await waitFor(() => expect(screen.getByTestId('probing')).toHaveTextContent('false'))
    expect(screen.getByTestId('status')).toHaveTextContent('signedOut')
    expect(screen.getByTestId('username')).toHaveTextContent('null')
    expect(screen.getByTestId('tenantId')).toHaveTextContent('null')
    expect(screen.getByTestId('expiresAt')).toHaveTextContent('null')
  })

  it('a 200 without a complete principal is never taken as root: principal stays null, not signedIn', async () => {
    mockSessionEndpoint(() => jsonResponse(200, envelope({ ok: true })))
    render(
      <AuthProvider>
        <PrincipalProbe />
      </AuthProvider>,
    )
    await waitFor(() => expect(screen.getByTestId('probing')).toHaveTextContent('false'))
    expect(screen.getByTestId('status')).toHaveTextContent('signedOut')
    expect(screen.getByTestId('username')).toHaveTextContent('null')
    expect(screen.getByTestId('tenantId')).toHaveTextContent('null')
  })

  it('a server error from the endpoint leaves principal null and status not signedIn', async () => {
    mockSessionEndpoint(() => jsonResponse(500, { error: { code: 'INTERNAL' } }))
    render(
      <AuthProvider>
        <PrincipalProbe />
      </AuthProvider>,
    )
    await waitFor(() => expect(screen.getByTestId('probing')).toHaveTextContent('false'))
    expect(screen.getByTestId('status')).toHaveTextContent('signedOut')
    expect(screen.getByTestId('username')).toHaveTextContent('null')
  })

  it('a session read refused while changes are paused ends paused: login screen, stored expiry kept', async () => {
    const expiry = String(Date.now() + 3_600_000)
    window.sessionStorage.setItem('cfgms.session.expiresAt', expiry)
    mockSessionEndpoint(() => jsonResponse(503, { error: { code: 'CHANGES_PAUSED' } }))
    render(
      <AuthProvider>
        <PrincipalProbe />
        <RequireAuth>
          <div>PROTECTED-CONTENT</div>
        </RequireAuth>
      </AuthProvider>,
    )
    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent('paused'))
    expect(screen.getByTestId('probing')).toHaveTextContent('false')
    expect(screen.getByTestId('username')).toHaveTextContent('null')
    expect(screen.queryByText('PROTECTED-CONTENT')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument()
    expect(window.sessionStorage.getItem('cfgms.session.expiresAt')).toBe(expiry)
  })

  it('another 503 from the endpoint still ends signedOut', async () => {
    mockSessionEndpoint(() => jsonResponse(503, { error: { code: 'SERVICE_UNAVAILABLE' } }))
    render(
      <AuthProvider>
        <PrincipalProbe />
      </AuthProvider>,
    )
    await waitFor(() => expect(screen.getByTestId('status')).toHaveTextContent('signedOut'))
    await waitFor(() => expect(screen.getByTestId('probing')).toHaveTextContent('false'))
    expect(screen.getByTestId('username')).toHaveTextContent('null')
  })

  it('a network failure reading the session leaves principal null and status not signedIn', async () => {
    fetchMock.mockRejectedValue(new TypeError('network down'))
    render(
      <AuthProvider>
        <PrincipalProbe />
      </AuthProvider>,
    )
    await waitFor(() => expect(screen.getByTestId('probing')).toHaveTextContent('false'))
    expect(screen.getByTestId('status')).toHaveTextContent('signedOut')
    expect(screen.getByTestId('username')).toHaveTextContent('null')
  })

  it('login() still sets the principal from the login response', async () => {
    mockPasskeyLoginEndpoints(200, {
      data: { ok: true, username: 'admin@msp-a', tenant_id: 'msp-a', root_scope: false },
    })
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    )
    act(() => screen.getByText('do-login').click())
    await waitFor(() => expect(screen.getByTestId('principal')).toHaveTextContent('admin@msp-a'))
    expect(screen.getByTestId('tenantId')).toHaveTextContent('msp-a')
    expect(screen.getByTestId('status')).toHaveTextContent('signedIn')
  })
})
