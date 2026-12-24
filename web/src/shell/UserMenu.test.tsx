// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, screen, fireEvent, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider, RequireAuth, useAuth } from '../auth/AuthContext.tsx'
import UserMenu from './UserMenu.tsx'

// UserMenu uses <Link> (react-router) for the "My Passkeys" menu item.
// All renders must be wrapped in a Router so Link can access route context.
function renderWithRouter(children: React.ReactNode) {
  return render(<MemoryRouter>{children}</MemoryRouter>)
}

function jsonResponse(status: number, body: unknown = {}): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockReset()
  document.documentElement.removeAttribute('data-theme')
  localStorage.clear()
  sessionStorage.clear()
})

afterEach(() => {
  vi.unstubAllGlobals()
  localStorage.clear()
})

const MOCK_PASSKEY_BEGIN_OPTIONS = {
  publicKey: {
    challenge: 'Y2hhbGxlbmdlLWJ5dGVz',
    timeout: 60000,
    rpId: 'localhost',
    allowCredentials: [],
    userVerification: 'required' as const,
  },
}

function makePublicKeyCredential(): PublicKeyCredential {
  const toArrayBuffer = (s: string) => new TextEncoder().encode(s).buffer as ArrayBuffer
  return {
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
}

// Drives a real sign-in through AuthProvider.login() — UserMenu has no
// login form of its own, so a principal only exists once something calls
// the provider's login() (same mechanism App.tsx's Login screen uses).
function SignedInHarness({ username }: { username: string }) {
  const { login } = useAuth()
  return (
    <>
      <button type="button" onClick={() => void login(username)}>
        drive-login
      </button>
      <UserMenu />
    </>
  )
}

async function signIn(username: string, expiresAt?: string) {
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
      return Promise.resolve(jsonResponse(200, MOCK_PASSKEY_BEGIN_OPTIONS))
    }
    if (url.endsWith('/api/v1/web/passkey/login/finish')) {
      return Promise.resolve(
        jsonResponse(200, {
          data: { ok: true, username, tenant_id: '', root_scope: false, expires_at: expiresAt },
        }),
      )
    }
    return Promise.resolve(jsonResponse(200))
  })
  renderWithRouter(
    <AuthProvider>
      <SignedInHarness username={username} />
    </AuthProvider>,
  )
  fireEvent.click(screen.getByRole('button', { name: 'drive-login' }))
  await waitFor(() =>
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/web/passkey/login/finish',
      expect.objectContaining({ method: 'POST' }),
    ),
  )
}

describe('UserMenu session expiry (Story #4597)', () => {
  it('shows the remaining time after sign-in', async () => {
    await signIn('admin@msp-a', new Date(Date.now() + 11 * 3_600_000 + 58 * 60_000 + 30_000).toISOString())
    await waitFor(() => expect(sessionStorage.getItem('cfgms.session.expiresAt')).not.toBeNull())
    fireEvent.click(screen.getByRole('button', { name: /account menu/i }))
    expect(screen.getByText('Session expires 11h58m')).toBeInTheDocument()
  })

  it('shows the remaining time after a reload using the stored value', () => {
    sessionStorage.setItem('cfgms.session.expiresAt', String(Date.now() + 42 * 60_000 + 30_000))
    renderWithRouter(
      <AuthProvider>
        <UserMenu />
      </AuthProvider>,
    )
    fireEvent.click(screen.getByRole('button', { name: /account menu/i }))
    expect(screen.getByText('Session expires 42m')).toBeInTheDocument()
  })

  it('omits the line when the expiry is unknown', async () => {
    await signIn('admin@msp-a')
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /account menu/i })).toHaveTextContent('AD'),
    )
    fireEvent.click(screen.getByRole('button', { name: /account menu/i }))
    expect(screen.queryByText(/Session expires/)).toBeNull()
  })

  it('ignores and clears a stored expiry that is in the past', () => {
    sessionStorage.setItem('cfgms.session.expiresAt', String(Date.now() - 1000))
    renderWithRouter(
      <AuthProvider>
        <UserMenu />
      </AuthProvider>,
    )
    fireEvent.click(screen.getByRole('button', { name: /account menu/i }))
    expect(screen.queryByText(/Session expires/)).toBeNull()
    expect(sessionStorage.getItem('cfgms.session.expiresAt')).toBeNull()
  })

  it('updates each minute', () => {
    vi.useFakeTimers()
    try {
      sessionStorage.setItem('cfgms.session.expiresAt', String(Date.now() + 10 * 60_000 + 30_000))
      renderWithRouter(
        <AuthProvider>
          <UserMenu />
        </AuthProvider>,
      )
      fireEvent.click(screen.getByRole('button', { name: /account menu/i }))
      expect(screen.getByText('Session expires 10m')).toBeInTheDocument()
      act(() => {
        vi.advanceTimersByTime(60_000)
      })
      expect(screen.getByText('Session expires 9m')).toBeInTheDocument()
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('UserMenu', () => {
  it('shows initials derived from the signed-in principal', async () => {
    await signIn('admin@msp-a')
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /account menu/i })).toHaveTextContent('AD'),
    )
    fireEvent.click(screen.getByRole('button', { name: /account menu/i }))
    expect(screen.getByText('admin@msp-a')).toBeInTheDocument()
  })

  it('derives initials from a two-part local address (dot-separated)', async () => {
    await signIn('jane.doe@msp-a')
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /account menu/i })).toHaveTextContent('JD'),
    )
  })

  it('shows the fallback avatar when no principal is signed in', () => {
    renderWithRouter(
      <AuthProvider>
        <UserMenu />
      </AuthProvider>,
    )
    expect(screen.getByRole('button', { name: /account menu/i })).toHaveTextContent('?')
  })

  it('opens the menu and dispatches logout on click', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse(204)))
    renderWithRouter(
      <AuthProvider>
        <UserMenu />
      </AuthProvider>,
    )
    fireEvent.click(screen.getByRole('button', { name: /account menu/i }))
    const signOut = screen.getByRole('menuitem', { name: /sign out/i })
    fireEvent.click(signOut)
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        '/api/v1/web/logout',
        expect.objectContaining({ method: 'POST' }),
      )
    })
  })

  describe('sign-out while the controller pauses changes', () => {
    const failureText = 'You are still signed in. Signing out did not work; try again.'

    const paused = () => jsonResponse(503, { error: { code: 'CHANGES_PAUSED' } })

    /** Renders the menu behind RequireAuth, as the app does, with a live session. */
    async function openMenu(answerLogout: () => Promise<Response>) {
      fetchMock.mockImplementation((input) => {
        const url = String(input)
        if (url.endsWith('/api/v1/web/logout')) return answerLogout()
        return Promise.resolve(
          jsonResponse(200, {
            data: { ok: true, username: 'admin@msp-a', tenant_id: '', root_scope: false },
          }),
        )
      })
      renderWithRouter(
        <AuthProvider>
          <RequireAuth>
            <UserMenu />
          </RequireAuth>
        </AuthProvider>,
      )
      const avatar = screen.getByRole('button', { name: /account menu/i })
      await waitFor(() => expect(avatar).toHaveTextContent('AD'))
      fireEvent.click(avatar)
    }

    function clickSignOut() {
      fireEvent.click(screen.getByRole('menuitem', { name: /sign out/i }))
    }

    function logoutCalls() {
      return fetchMock.mock.calls.filter((c) => String(c[0]).endsWith('/api/v1/web/logout'))
    }

    it.each([200, 401])('shows the login screen and no failure on %i', async (status) => {
      await openMenu(() => Promise.resolve(jsonResponse(status)))
      clickSignOut()
      expect(
        await screen.findByRole('button', { name: /sign in with a passkey/i }),
      ).toBeInTheDocument()
      expect(screen.queryByText(failureText)).not.toBeInTheDocument()
      expect(screen.queryByText(/session expired/i)).not.toBeInTheDocument()
    })

    it('stays signed in and says so when changes are paused', async () => {
      await openMenu(() => Promise.resolve(paused()))
      clickSignOut()
      expect(await screen.findByRole('alert')).toHaveTextContent(failureText)
      expect(screen.getByText('admin@msp-a')).toBeInTheDocument()
      expect(screen.getByRole('menuitem', { name: /sign out/i })).toBeInTheDocument()
    })

    it('handles a failure of a sign-out started with the keyboard', async () => {
      await openMenu(() => Promise.resolve(paused()))
      fireEvent.keyDown(screen.getByRole('menuitem', { name: /sign out/i }), { key: 'Enter' })
      expect(await screen.findByRole('alert')).toHaveTextContent(failureText)
    })

    it('shows the failure even when the menu was closed before the answer', async () => {
      let answer: (response: Response) => void = () => {}
      await openMenu(
        () =>
          new Promise<Response>((resolve) => {
            answer = resolve
          }),
      )
      clickSignOut()
      fireEvent.keyDown(document, { key: 'Escape' })
      expect(screen.queryByRole('menu')).not.toBeInTheDocument()
      act(() => answer(paused()))
      expect(await screen.findByRole('alert')).toHaveTextContent(failureText)
    })

    it('sends the request again on a second click and signs out on 200', async () => {
      let answer = paused()
      await openMenu(() => Promise.resolve(answer))
      clickSignOut()
      await screen.findByRole('alert')
      expect(logoutCalls()).toHaveLength(1)

      answer = jsonResponse(200)
      clickSignOut()
      expect(
        await screen.findByRole('button', { name: /sign in with a passkey/i }),
      ).toBeInTheDocument()
      expect(logoutCalls()).toHaveLength(2)
      expect(screen.queryByText(failureText)).not.toBeInTheDocument()
    })
  })

  it('toggles the theme attribute on the document root', () => {
    renderWithRouter(
      <AuthProvider>
        <UserMenu />
      </AuthProvider>,
    )
    fireEvent.click(screen.getByRole('button', { name: /account menu/i }))
    fireEvent.click(screen.getByRole('button', { name: /^dark$/i }))
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark')
    fireEvent.click(screen.getByRole('button', { name: /^light$/i }))
    expect(document.documentElement.getAttribute('data-theme')).toBe('light')
    fireEvent.click(screen.getByRole('button', { name: /^auto$/i }))
    expect(document.documentElement.hasAttribute('data-theme')).toBe(false)
  })

  it('persists the theme choice to localStorage under the allowlisted key', () => {
    renderWithRouter(
      <AuthProvider>
        <UserMenu />
      </AuthProvider>,
    )
    fireEvent.click(screen.getByRole('button', { name: /account menu/i }))
    fireEvent.click(screen.getByRole('button', { name: /^dark$/i }))
    expect(localStorage.getItem('cfgms.theme')).toBe('dark')
  })

  it('restores the persisted theme choice on mount', () => {
    localStorage.setItem('cfgms.theme', 'dark')
    renderWithRouter(
      <AuthProvider>
        <UserMenu />
      </AuthProvider>,
    )
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark')
  })

  it('ignores a corrupt stored theme value and falls back to auto', () => {
    localStorage.setItem('cfgms.theme', 'not-a-real-theme')
    renderWithRouter(
      <AuthProvider>
        <UserMenu />
      </AuthProvider>,
    )
    expect(document.documentElement.hasAttribute('data-theme')).toBe(false)
  })

  it('closes on Escape', () => {
    renderWithRouter(
      <AuthProvider>
        <UserMenu />
      </AuthProvider>,
    )
    fireEvent.click(screen.getByRole('button', { name: /account menu/i }))
    expect(screen.getByRole('menu')).toBeInTheDocument()
    act(() => {
      fireEvent.keyDown(document, { key: 'Escape' })
    })
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
  })
})
