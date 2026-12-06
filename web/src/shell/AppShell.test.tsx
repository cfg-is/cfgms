// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { useEffect, useRef } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { AuthProvider, useAuth } from '../auth/AuthContext.tsx'
import FleetOverview from '../fleet/FleetOverview.tsx'
import AppShell from './AppShell.tsx'
import { SESSION_PATH, sessionResponse, withSessionProbe } from '../test/sessionProbe.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  // The provider restores the principal from GET /api/v1/web/session; the probe answers it
  // (as a root operator) and passes every other request to fetchMock.
  vi.stubGlobal('fetch', withSessionProbe(fetchMock))
  fetchMock.mockReset()
  // The fleet view (#2497) fetches its steward page on mount; the health tiles
  // (Issue #2729) also fetch on mount. Use mockImplementation to create a fresh
  // Response per call — a shared Response from mockResolvedValue would have its
  // body consumed by the health fetch, breaking the stewards fetch.
  fetchMock.mockImplementation(() =>
    Promise.resolve(
      new Response(
        JSON.stringify({
          data: { stewards: [], total: 0, limit: 50, offset: 0 },
          timestamp: new Date().toISOString(),
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    ),
  )
  document.body.className = ''
})

afterEach(() => {
  vi.unstubAllGlobals()
})

/**
 * Renders AppShell as a layout route with FleetOverview at the index route.
 * AppShell provides search state via Outlet context, which FleetOverview
 * reads via useOutletContext.
 */
function mountShell() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <AuthProvider>
        <Routes>
          <Route path="/" element={<AppShell />}>
            <Route index element={<FleetOverview />} />
          </Route>
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  )
}

/** Mounts the shell and waits for the restored principal to replace its loading state. */
async function renderShell() {
  const result = mountShell()
  await screen.findByRole('navigation')
  return result
}

describe('AppShell', () => {
  it('shows the Directory entry only when directory:read is proven', async () => {
    fetchMock.mockImplementation((input) =>
      Promise.resolve(
        String(input).startsWith('/api/v1/directory/')
          ? new Response('{}', { status: 403 })
          : new Response(
              JSON.stringify({ data: { stewards: [], total: 0, limit: 50, offset: 0 }, timestamp: 't' }),
              { status: 200 },
            ),
      ),
    )
    await renderShell()
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([u]) => String(u).startsWith('/api/v1/directory/'))).toBe(true),
    )
    expect(screen.queryByRole('link', { name: 'Directory' })).toBeNull()
  })

  it('lists Directory with Users, Groups and Credentials links when access is granted', async () => {
    await renderShell()
    expect(await screen.findByRole('link', { name: 'Directory' })).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Users' }).getAttribute('href')).toBe('/directory/users')
    expect(screen.getByRole('link', { name: 'Groups' }).getAttribute('href')).toBe('/directory/groups')
    expect(screen.getByRole('link', { name: 'Credentials' }).getAttribute('href')).toBe('/directory/credentials')
  })

  it('renders sidebar navigation with Fleet, Modules, Config, Workflows, Scripts, Registration, Reports, Audit, and Accounts as links', async () => {
    await renderShell()
    expect(screen.getByRole('navigation')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /^fleet$/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /modules/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /config/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /workflows/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /scripts/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /registration/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /reports/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /audit/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /accounts/i })).toBeInTheDocument()
  })

  it('renders the Support access entry beside Tenants as a link to /support-access', async () => {
    await renderShell()
    expect(screen.getByRole('link', { name: /support access/i })).toHaveAttribute('href', '/support-access')
    expect(screen.getByRole('link', { name: /^tenants$/i })).toHaveAttribute('href', '/tenants')
  })

  it('renders the Email delivery entry below Support access as a link to /email-delivery (Issue #6247)', async () => {
    await renderShell()
    const email = screen.getByRole('link', { name: /^email delivery$/i })
    expect(email).toHaveAttribute('href', '/email-delivery')
    const links = within(screen.getByRole('navigation')).getAllByRole('link')
    expect(links.indexOf(email)).toBe(links.indexOf(screen.getByRole('link', { name: /support access/i })) + 1)
  })

  it('renders the Approvals entry as a link to /approvals (Issue #5450)', async () => {
    await renderShell()
    expect(screen.getByRole('link', { name: /^approvals$/i })).toHaveAttribute('href', '/approvals')
  })

  it('renders the Fleet query entry directly under Fleet as a link to /osquery (Issue #5460)', async () => {
    await renderShell()
    const query = screen.getByRole('link', { name: /^fleet query$/i })
    expect(query).toHaveAttribute('href', '/osquery')
    const links = within(screen.getByRole('navigation')).getAllByRole('link')
    const fleetIndex = links.indexOf(screen.getByRole('link', { name: /^fleet$/i }))
    expect(links[fleetIndex + 1]).toBe(query)
  })

  it('renders the Hyper-V profiles entry after Scripts as a link to /hyperv/profiles (Issue #5461)', async () => {
    await renderShell()
    const entry = screen.getByRole('link', { name: /^hyper-v profiles$/i })
    expect(entry).toHaveAttribute('href', '/hyperv/profiles')
    const links = within(screen.getByRole('navigation')).getAllByRole('link')
    expect(links[links.indexOf(screen.getByRole('link', { name: /^scripts$/i })) + 1]).toBe(entry)
  })

  it('renders the API keys entry as a link to /api-keys (Issue #5441)', async () => {
    await renderShell()
    expect(screen.getByRole('link', { name: /^api keys$/i })).toHaveAttribute('href', '/api-keys')
  })

  it('renders the Automation grants entry as a link to /automation/grants (Issue #6035)', async () => {
    await renderShell()
    expect(screen.getByRole('link', { name: /^automation grants$/i })).toHaveAttribute(
      'href',
      '/automation/grants',
    )
  })

  it('renders the Notify channels entry as a link to /automation/notify-channels (Epic #6490)', async () => {
    await renderShell()
    expect(screen.getByRole('link', { name: /^notify channels$/i })).toHaveAttribute(
      'href',
      '/automation/notify-channels',
    )
  })

  it('renders the Cluster nodes entry as a link to /cluster (Issue #5462)', async () => {
    await renderShell()
    expect(screen.getByRole('link', { name: /^cluster nodes$/i })).toHaveAttribute('href', '/cluster')
  })

  it('all nav items are real links; no soon-tagged placeholders remain (Issue #2732, #2934, #2935)', async () => {
    await renderShell()
    expect(screen.queryAllByText(/soon/i)).toHaveLength(0)
    expect(screen.getByRole('link', { name: /^fleet$/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /modules/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /config/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /workflows/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /scripts/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /registration/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /reports/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /audit/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /accounts/i })).toBeInTheDocument()
  })

  it('mounts the fleet overview (#2497) in the content area', async () => {
    await renderShell()
    expect(
      screen.getByRole('heading', { name: 'Fleet', level: 1 }),
    ).toBeInTheDocument()
    expect(
      await screen.findByText(/no stewards enrolled yet/i),
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /columns/i })).toBeInTheDocument()
  })

  it('renders the tenant switcher, search, alert center, and user menu', async () => {
    await renderShell()
    expect(screen.getByRole('button', { name: /root/i })).toBeInTheDocument()
    expect(screen.getByRole('searchbox')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /notifications/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /account menu/i })).toBeInTheDocument()
  })

  it('opens the mobile drawer via the hamburger button and shows a scrim', async () => {
    await renderShell()
    const hamburger = screen.getByRole('button', { name: /open navigation/i })
    fireEvent.click(hamburger)
    expect(document.body.classList.contains('drawer')).toBe(true)
  })

  it('closes the drawer on Escape', async () => {
    await renderShell()
    fireEvent.click(screen.getByRole('button', { name: /open navigation/i }))
    expect(document.body.classList.contains('drawer')).toBe(true)
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(document.body.classList.contains('drawer')).toBe(false)
  })

  it('closes the drawer when the scrim is clicked', async () => {
    await renderShell()
    fireEvent.click(screen.getByRole('button', { name: /open navigation/i }))
    fireEvent.click(screen.getByTestId('shell-scrim'))
    expect(document.body.classList.contains('drawer')).toBe(false)
  })

  // ── Tenant-scoped rootPath propagation (Issue #2919) ──────────────────────
  // AppShell wires TenantScopeProvider rootPath={principal?.tenantId ?? ''}.
  // For a tenant-scoped account this is the wiring that confines the UI session
  // to its own subtree: a user scoped to 'msp-a' must get rootPath='msp-a' and
  // must NOT be able to browse a sibling like 'msp-b'.
  //
  // Production mounts AppShell only once signed in (RequireAuth), so principal
  // is already populated when TenantScopeProvider initialises its scope from
  // rootPath. This harness mirrors that ordering: it logs in on mount and only
  // mounts AppShell once principal is set.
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

  function loginScopeMock(tenantId: string) {
    // No session until login() succeeds: the provider's session read 401s, like every
    // other call here, so the shell mounts only with the principal login returns.
    vi.stubGlobal('fetch', withSessionProbe(fetchMock, null))
    vi.stubGlobal('navigator', {
      credentials: { get: vi.fn().mockResolvedValue(makePublicKeyCredential()) },
    })
    fetchMock.mockImplementation((input) => {
      const url = String(input)
      if (url.endsWith('/api/v1/web/csrf')) {
        document.cookie = '__Host-cfgms_csrf_pre=pre-tok-shell; path=/; Secure'
        return Promise.resolve(new Response(null, { status: 204 }))
      }
      if (url.endsWith('/api/v1/web/passkey/login/begin')) {
        return Promise.resolve(new Response(JSON.stringify(MOCK_PASSKEY_BEGIN_OPTIONS), {
          status: 200, headers: { 'Content-Type': 'application/json' },
        }))
      }
      if (url.endsWith('/api/v1/web/passkey/login/finish')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              data: {
                ok: true,
                username: 'admin@msp-a',
                tenant_id: tenantId,
                root_scope: tenantId === '',
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      // fleet stewards + health tiles
      return Promise.resolve(
        new Response(
          JSON.stringify({
            data: { stewards: [], total: 0, limit: 50, offset: 0 },
            timestamp: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
    })
  }

  /**
   * Logs the given user in on mount, then mounts AppShell only after the
   * principal is populated — mirroring RequireAuth gating so AppShell's first
   * render already has principal.tenantId (which TenantScopeProvider reads once
   * to seed its scope state).
   */
  function ScopedShellHarness({ username }: { username: string }) {
    const { principal, login } = useAuth()
    const started = useRef(false)
    useEffect(() => {
      if (started.current) return
      started.current = true
      void login(username)
    }, [login, username])
    if (principal === null) return <span>signing in…</span>
    return (
      <Routes>
        <Route path="/" element={<AppShell />}>
          <Route index element={<FleetOverview />} />
        </Route>
      </Routes>
    )
  }

  function renderScopedShell(username: string) {
    return render(
      <MemoryRouter initialEntries={['/']}>
        <AuthProvider>
          <ScopedShellHarness username={username} />
        </AuthProvider>
      </MemoryRouter>,
    )
  }

  it("propagates a signed-in account's tenantId to the tenant scope rootPath", async () => {
    loginScopeMock('msp-a')
    renderScopedShell('admin@msp-a')

    // The scope switcher reflects rootPath: a tenant-scoped account shows its
    // own path ('msp-a'), not the root 'root' label.
    const scopeButton = await screen.findByRole('button', { name: /msp-a/i })
    expect(scopeButton).toBeInTheDocument()
    expect(scopeButton).not.toHaveAccessibleName(/root/i)
  })

  it('confines a tenant-scoped session to its own subtree (cannot browse a sibling tenant)', async () => {
    loginScopeMock('msp-a')
    renderScopedShell('admin@msp-a')

    // Open the scope switcher; the only selectable scope is the account's own
    // rootPath. A sibling tenant ('msp-b') is not reachable from this session.
    const scopeButton = await screen.findByRole('button', { name: /msp-a/i })
    fireEvent.click(scopeButton)
    const menu = screen.getByRole('menu')
    expect(menu).toHaveTextContent('msp-a')
    expect(menu).not.toHaveTextContent('msp-b')
  })

  it('a root-scoped account (empty tenantId) keeps rootPath empty and shows the root scope', async () => {
    loginScopeMock('')
    renderScopedShell('root-admin')

    // Empty tenantId → rootPath '' → the switcher renders the 'root' label.
    const scopeButton = await screen.findByRole('button', { name: /root/i })
    expect(scopeButton).toHaveAccessibleName(/root/i)
  })
})

describe('AppShell — principal restore (Issue #6473)', () => {
  /** Holds GET /api/v1/web/session open until the test releases it. */
  function deferSession() {
    let release!: (response: Response) => void
    const pending = new Promise<Response>((resolve) => {
      release = resolve
    })
    vi.stubGlobal('fetch', ((input: Parameters<typeof fetch>[0], init?: RequestInit) =>
      String(input) === SESSION_PATH ? pending : fetchMock(input, init)) as typeof fetch)
    return release
  }

  it('shows a loading state and makes no tenant-dependent request while the session read is pending', async () => {
    const release = deferSession()
    mountShell()

    expect(await screen.findByTestId('shell-loading')).toBeInTheDocument()
    expect(screen.queryByRole('navigation')).not.toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: 'Fleet', level: 1 })).not.toBeInTheDocument()
    // Give an effect that wrongly ran before the principal was known time to fire.
    await new Promise((resolve) => setTimeout(resolve, 50))
    expect(fetchMock).not.toHaveBeenCalled()

    release(sessionResponse())
    expect(await screen.findByRole('navigation')).toBeInTheDocument()
    expect(screen.queryByTestId('shell-loading')).not.toBeInTheDocument()
    await waitFor(() => expect(fetchMock).toHaveBeenCalled())
  })

  it('scopes the shell to the tenant the session read returns, never to root', async () => {
    vi.stubGlobal(
      'fetch',
      withSessionProbe(fetchMock, { username: 'msp-user', tenant_id: 'msp-a', root_scope: false }),
    )
    mountShell()

    const scopeButton = await screen.findByRole('button', { name: /msp-a/i })
    expect(scopeButton).not.toHaveAccessibleName(/root/i)
  })

  it('stays on the loading state, not the root view, when the session cannot be read', async () => {
    vi.stubGlobal('fetch', withSessionProbe(fetchMock, null))
    mountShell()

    expect(await screen.findByTestId('shell-loading')).toBeInTheDocument()
    await new Promise((resolve) => setTimeout(resolve, 50))
    expect(screen.queryByRole('navigation')).not.toBeInTheDocument()
    expect(fetchMock).not.toHaveBeenCalled()
  })
})

describe('AppShell — elevation banner (Issue #4725)', () => {
  function routeFeed(items: unknown[]) {
    fetchMock.mockImplementation((input) => {
      const url = String(input)
      const body = url.includes('/api/v1/tenant-crossings/active')
        ? { data: items }
        : { data: { stewards: [], total: 0, limit: 50, offset: 0 }, timestamp: new Date().toISOString() }
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }))
    })
  }

  it('shows the banner and a bell badge when the feed lists a break-glass', async () => {
    routeFeed([
      { id: 'c-1', tenant_id: 'msp-a', kind: 'break_glass', principal_name: 'root-op', reason_category: 'security_incident', tenant_name: 'MSP A', expires_at: '2099-01-01T00:00:00Z' },
    ])
    // A tenant-scoped session: a root session is not shown break-glass notices in the bell.
    vi.stubGlobal(
      'fetch',
      withSessionProbe(fetchMock, { username: 'msp-user', tenant_id: 'msp-a', root_scope: false }),
    )
    await renderShell()
    expect(await screen.findByTestId('elevation-banner')).toHaveTextContent('root-op')
    expect(screen.getByTestId('alert-badge')).toHaveTextContent('1')
  })

  it('shows no banner for an empty feed', async () => {
    routeFeed([])
    await renderShell()
    await screen.findByText(/no stewards enrolled yet/i)
    expect(screen.queryByTestId('elevation-banner')).not.toBeInTheDocument()
  })
})
