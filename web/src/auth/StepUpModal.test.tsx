// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import StepUpModal from './StepUpModal.tsx'
import { followsLostReplay, type StepUpRequest } from '../api/client.ts'

// ── Helpers ──────────────────────────────────────────────────────────────────

function jsonResponse(status: number, body: unknown = {}): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

/** Wraps a payload in the controller's response envelope (Server.writeResponse) — Issue #4505. */
function envelope(data: unknown): { data: unknown; timestamp: string } {
  return { data, timestamp: '2026-10-02T00:00:00Z' }
}

/** Minimal presence/begin options JSON (matches go-webauthn CredentialAssertion shape). */
const MOCK_BEGIN_OPTIONS = {
  publicKey: {
    challenge: 'Y2hhbGxlbmdlLWJ5dGVz',
    timeout: 60000,
    rpId: 'localhost',
    allowCredentials: [
      {
        type: 'public-key' as const,
        id: 'Y3JlZGVudGlhbC1pZA',
        transports: ['internal'],
      },
    ],
    userVerification: 'required' as const,
  },
}

/** Minimal PublicKeyCredential stub matching the shape StepUpModal expects. */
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

const defaultRequest: StepUpRequest = {
  path: '/api/v1/modules/approvals/cfgms:test:1.0.0:AAAA/approve',
  init: { method: 'POST', body: JSON.stringify({ note: 'lgtm' }) },
  presenceRequired: true,
  permission: 'module:approve',
}

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  vi.unstubAllGlobals()
})

// ── Loading and waiting states ────────────────────────────────────────────────

describe('StepUpModal — initial states', () => {
  it('shows a disabled "Preparing…" button while fetching the challenge', () => {
    // Presence/begin never resolves so the modal stays in loading state.
    fetchMock.mockReturnValue(new Promise(() => undefined))
    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername="admin@msp-a"
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )
    expect(screen.getByRole('button', { name: /preparing/i })).toBeDisabled()
  })

  it('shows "Verify with passkey" button after challenge arrives', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername="admin@msp-a"
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )
    await waitFor(() =>
      expect(
        screen.getByTestId('step-up-verify-btn'),
      ).toBeInTheDocument(),
    )
  })

  it('shows the principal username in the description', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername="admin@msp-a"
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )
    await waitFor(() =>
      expect(screen.getByText(/admin@msp-a/)).toBeInTheDocument(),
    )
  })

  it('shows error state when presence/begin fails', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(403, { error: 'forbidden' }))
    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername={null}
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )
    await waitFor(() =>
      expect(screen.getByTestId('step-up-error')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('step-up-retry-btn')).toBeInTheDocument()
  })
})

// ── Cancel ───────────────────────────────────────────────────────────────────

describe('StepUpModal — cancel', () => {
  it('calls onCancel when the cancel button is clicked', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
    const onCancel = vi.fn()
    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername="admin@msp-a"
        onSuccess={vi.fn()}
        onCancel={onCancel}
      />,
    )
    // Wait for waiting state so Cancel is enabled.
    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    act(() => screen.getByTestId('step-up-cancel-btn').click())
    expect(onCancel).toHaveBeenCalledTimes(1)
  })

  it('cancel button is disabled while ceremony is in progress', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
    // credentials.get never resolves → keeps modal in 'running' phase.
    vi.stubGlobal('navigator', {
      credentials: { get: vi.fn(() => new Promise(() => undefined)) },
    })
    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername={null}
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )
    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    act(() => screen.getByTestId('step-up-verify-btn').click())
    await waitFor(() =>
      expect(screen.getByTestId('step-up-cancel-btn')).toBeDisabled(),
    )
  })
})

// ── Successful ceremony ───────────────────────────────────────────────────────

describe('StepUpModal — presence action binding (Issue #5142)', () => {
  it('sends the retried request method, path, body hash and permission to presence/begin', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
    render(
      <StepUpModal
        request={{
          ...defaultRequest,
          path: '/api/v1/modules/approvals/x/approve?tenant=t1',
          init: { method: 'post', body: 'hello' },
        }}
        principalUsername={null}
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )
    await waitFor(() => screen.getByTestId('step-up-verify-btn'))

    const beginCall = fetchMock.mock.calls.find(([u]) => String(u).includes('presence/begin'))
    expect(beginCall).toBeDefined()
    const sent = JSON.parse(String(beginCall?.[1]?.body)) as Record<string, string>
    expect(sent).toEqual({
      method: 'POST',
      path: '/api/v1/modules/approvals/x/approve?tenant=t1',
      // SHA-256("hello")
      body_hash: '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
      permission_id: 'module:approve',
    })
  })

  it('hashes a bodyless request as the empty string', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
    render(
      <StepUpModal
        request={{ ...defaultRequest, init: { method: 'POST' } }}
        principalUsername={null}
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )
    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    const beginCall = fetchMock.mock.calls.find(([u]) => String(u).includes('presence/begin'))
    const sent = JSON.parse(String(beginCall?.[1]?.body)) as Record<string, string>
    expect(sent.body_hash).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    )
  })
})

describe('StepUpModal — successful assertion', () => {
  it('calls onSuccess with the retry response after full ceremony', async () => {
    const mockCred = makePublicKeyCredential()
    vi.stubGlobal('navigator', {
      credentials: { get: vi.fn().mockResolvedValue(mockCred) },
    })

    const retryResponse = jsonResponse(200, { ok: true })
    fetchMock.mockImplementation((url) => {
      const u = String(url)
      if (u.includes('presence/begin')) return Promise.resolve(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
      if (u.includes('presence/finish')) {
        return Promise.resolve(
          jsonResponse(200, envelope({ presence_token: 'tok-abc123', expires_in: 30 })),
        )
      }
      // retry of the original request
      return Promise.resolve(retryResponse)
    })

    const onSuccess = vi.fn()
    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername="admin@msp-a"
        onSuccess={onSuccess}
        onCancel={vi.fn()}
      />,
    )

    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    act(() => screen.getByTestId('step-up-verify-btn').click())

    await waitFor(() => expect(onSuccess).toHaveBeenCalledTimes(1))
    const [response] = onSuccess.mock.calls[0] as [Response]
    expect(response.status).toBe(200)
  })

  it('sends X-Presence-Token header on the retry request', async () => {
    const mockCred = makePublicKeyCredential()
    vi.stubGlobal('navigator', {
      credentials: { get: vi.fn().mockResolvedValue(mockCred) },
    })

    fetchMock.mockImplementation((url) => {
      const u = String(url)
      if (u.includes('presence/begin')) return Promise.resolve(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
      if (u.includes('presence/finish')) {
        return Promise.resolve(
          jsonResponse(200, { presence_token: 'test-presence-token', expires_in: 30 }),
        )
      }
      return Promise.resolve(jsonResponse(200, {}))
    })

    const onSuccess = vi.fn()
    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername={null}
        onSuccess={onSuccess}
        onCancel={vi.fn()}
      />,
    )

    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    act(() => screen.getByTestId('step-up-verify-btn').click())
    await waitFor(() => expect(onSuccess).toHaveBeenCalledTimes(1))

    // Find the retry call (the one that's not begin or finish).
    const retryCalls = fetchMock.mock.calls.filter(
      ([u]) =>
        !String(u).includes('presence/begin') && !String(u).includes('presence/finish'),
    )
    expect(retryCalls.length).toBe(1)
    const retryHeaders = new Headers(retryCalls[0]?.[1]?.headers)
    expect(retryHeaders.get('X-Presence-Token')).toBe('test-presence-token')
  })
})

// ── Assertion failure / cancel ────────────────────────────────────────────────

describe('StepUpModal — assertion failure', () => {
  it('shows error when credentials.get() throws NotAllowedError (user cancelled)', async () => {
    vi.stubGlobal('navigator', {
      credentials: {
        get: vi.fn().mockRejectedValue(
          new DOMException('User cancelled', 'NotAllowedError'),
        ),
      },
    })

    fetchMock.mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername={null}
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )

    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    act(() => screen.getByTestId('step-up-verify-btn').click())

    await waitFor(() =>
      expect(screen.getByTestId('step-up-error')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('step-up-error').textContent).toMatch(/cancelled/i)
  })

  it('shows error when presence/finish fails', async () => {
    const mockCred = makePublicKeyCredential()
    vi.stubGlobal('navigator', {
      credentials: { get: vi.fn().mockResolvedValue(mockCred) },
    })

    fetchMock.mockImplementation((url) => {
      const u = String(url)
      if (u.includes('presence/begin')) return Promise.resolve(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
      if (u.includes('presence/finish')) return Promise.resolve(jsonResponse(400, { error: 'WEBAUTHN_VERIFY_ERROR' }))
      return Promise.resolve(jsonResponse(200, {}))
    })

    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername={null}
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )

    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    act(() => screen.getByTestId('step-up-verify-btn').click())

    await waitFor(() =>
      expect(screen.getByTestId('step-up-error')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('step-up-retry-btn')).toBeInTheDocument()
  })

  it('does not call onSuccess or onCancel after assertion failure', async () => {
    vi.stubGlobal('navigator', {
      credentials: {
        get: vi.fn().mockRejectedValue(new DOMException('fail', 'NotAllowedError')),
      },
    })

    fetchMock.mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
    const onSuccess = vi.fn()
    const onCancel = vi.fn()
    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername={null}
        onSuccess={onSuccess}
        onCancel={onCancel}
      />,
    )

    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    act(() => screen.getByTestId('step-up-verify-btn').click())
    await waitFor(() => screen.getByTestId('step-up-error'))

    expect(onSuccess).not.toHaveBeenCalled()
    expect(onCancel).not.toHaveBeenCalled()
  })
})

// ── Retry ─────────────────────────────────────────────────────────────────────

describe('StepUpModal — retry', () => {
  it('calls presence/begin again when Try again is clicked', async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse(403, { error: 'forbidden' }))
      .mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))

    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername={null}
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )

    // First begin fails → error state.
    await waitFor(() => screen.getByTestId('step-up-retry-btn'))
    act(() => screen.getByTestId('step-up-retry-btn').click())

    // Second begin succeeds → waiting state.
    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    const beginCalls = fetchMock.mock.calls.filter(([u]) =>
      String(u).includes('presence/begin'),
    )
    expect(beginCalls.length).toBe(2)
  })
})

// ── Elevation path (presenceRequired: false) ──────────────────────────────────

const elevationRequest: StepUpRequest = {
  path: '/api/v1/accounts/admin/delete',
  init: { method: 'DELETE' },
  presenceRequired: false,
  permission: '',
}

describe('StepUpModal — elevation path (presenceRequired: false)', () => {
  it('calls elevate/begin (not presence/begin) when presenceRequired is false', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
    render(
      <StepUpModal
        request={elevationRequest}
        principalUsername="admin@msp-a"
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )
    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    const beginCalls = fetchMock.mock.calls.map(([u]) => String(u))
    expect(beginCalls.some((u) => u.includes('elevate/begin'))).toBe(true)
    expect(beginCalls.some((u) => u.includes('presence/begin'))).toBe(false)
  })

  it('calls elevate/finish (not presence/finish) and completes ceremony', async () => {
    const mockCred = makePublicKeyCredential()
    vi.stubGlobal('navigator', {
      credentials: { get: vi.fn().mockResolvedValue(mockCred) },
    })

    const retryResponse = jsonResponse(200, { ok: true })
    fetchMock.mockImplementation((url) => {
      const u = String(url)
      if (u.includes('elevate/begin')) return Promise.resolve(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
      if (u.includes('elevate/finish')) {
        return Promise.resolve(
          jsonResponse(200, { assurance: 'strong', elevated_at: '2026-01-01T00:00:00Z' }),
        )
      }
      return Promise.resolve(retryResponse)
    })

    const onSuccess = vi.fn()
    render(
      <StepUpModal
        request={elevationRequest}
        principalUsername="admin@msp-a"
        onSuccess={onSuccess}
        onCancel={vi.fn()}
      />,
    )

    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    act(() => screen.getByTestId('step-up-verify-btn').click())
    await waitFor(() => expect(onSuccess).toHaveBeenCalledTimes(1))

    const finishCalls = fetchMock.mock.calls.map(([u]) => String(u))
    expect(finishCalls.some((u) => u.includes('elevate/finish'))).toBe(true)
    expect(finishCalls.some((u) => u.includes('presence/finish'))).toBe(false)
  })

  it('does NOT attach X-Presence-Token on the retry for elevation path', async () => {
    const mockCred = makePublicKeyCredential()
    vi.stubGlobal('navigator', {
      credentials: { get: vi.fn().mockResolvedValue(mockCred) },
    })

    fetchMock.mockImplementation((url) => {
      const u = String(url)
      if (u.includes('elevate/begin')) return Promise.resolve(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
      if (u.includes('elevate/finish')) {
        return Promise.resolve(
          jsonResponse(200, { assurance: 'strong', elevated_at: '2026-01-01T00:00:00Z' }),
        )
      }
      return Promise.resolve(jsonResponse(200, {}))
    })

    const onSuccess = vi.fn()
    render(
      <StepUpModal
        request={elevationRequest}
        principalUsername={null}
        onSuccess={onSuccess}
        onCancel={vi.fn()}
      />,
    )

    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    act(() => screen.getByTestId('step-up-verify-btn').click())
    await waitFor(() => expect(onSuccess).toHaveBeenCalledTimes(1))

    const retryCalls = fetchMock.mock.calls.filter(
      ([u]) =>
        !String(u).includes('elevate/begin') && !String(u).includes('elevate/finish'),
    )
    expect(retryCalls.length).toBe(1)
    const retryHeaders = new Headers(retryCalls[0]?.[1]?.headers)
    expect(retryHeaders.get('X-Presence-Token')).toBeNull()
  })

  it('re-attaches X-CSRF-Token on the elevation retry for unsafe methods', async () => {
    // Set a CSRF cookie readable by the modal's readSessionCsrf().
    document.cookie = '__Host-cfgms_csrf=csrf-tok-elevate; path=/; Secure'

    const mockCred = makePublicKeyCredential()
    vi.stubGlobal('navigator', {
      credentials: { get: vi.fn().mockResolvedValue(mockCred) },
    })

    fetchMock.mockImplementation((url) => {
      const u = String(url)
      if (u.includes('elevate/begin')) return Promise.resolve(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
      if (u.includes('elevate/finish')) {
        return Promise.resolve(
          jsonResponse(200, { assurance: 'strong', elevated_at: '2026-01-01T00:00:00Z' }),
        )
      }
      return Promise.resolve(jsonResponse(200, {}))
    })

    const onSuccess = vi.fn()
    render(
      <StepUpModal
        request={elevationRequest}
        principalUsername={null}
        onSuccess={onSuccess}
        onCancel={vi.fn()}
      />,
    )

    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    act(() => screen.getByTestId('step-up-verify-btn').click())
    await waitFor(() => expect(onSuccess).toHaveBeenCalledTimes(1))

    const retryCalls = fetchMock.mock.calls.filter(
      ([u]) =>
        !String(u).includes('elevate/begin') && !String(u).includes('elevate/finish'),
    )
    expect(retryCalls.length).toBe(1)
    const retryHeaders = new Headers(retryCalls[0]?.[1]?.headers)
    expect(retryHeaders.get('X-CSRF-Token')).toBe('csrf-tok-elevate')
  })

  it('shows error when elevate/begin fails', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(503, { error: 'WEBAUTHN_NOT_CONFIGURED' }))
    render(
      <StepUpModal
        request={elevationRequest}
        principalUsername={null}
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )
    await waitFor(() => expect(screen.getByTestId('step-up-error')).toBeInTheDocument())
    expect(screen.getByTestId('step-up-retry-btn')).toBeInTheDocument()
  })

  it('shows error when elevate/finish fails', async () => {
    const mockCred = makePublicKeyCredential()
    vi.stubGlobal('navigator', {
      credentials: { get: vi.fn().mockResolvedValue(mockCred) },
    })

    fetchMock.mockImplementation((url) => {
      const u = String(url)
      if (u.includes('elevate/begin')) return Promise.resolve(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
      if (u.includes('elevate/finish')) return Promise.resolve(jsonResponse(400, { error: 'WEBAUTHN_VERIFY_ERROR' }))
      return Promise.resolve(jsonResponse(200, {}))
    })

    render(
      <StepUpModal
        request={elevationRequest}
        principalUsername={null}
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )

    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    act(() => screen.getByTestId('step-up-verify-btn').click())

    await waitFor(() =>
      expect(screen.getByTestId('step-up-error')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('step-up-retry-btn')).toBeInTheDocument()
  })

  it('calls elevate/begin again on retry after elevate/begin failure', async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse(503, { error: 'WEBAUTHN_NOT_CONFIGURED' }))
      .mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))

    render(
      <StepUpModal
        request={elevationRequest}
        principalUsername={null}
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )

    await waitFor(() => screen.getByTestId('step-up-retry-btn'))
    act(() => screen.getByTestId('step-up-retry-btn').click())

    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    const elevateCalls = fetchMock.mock.calls.filter(([u]) =>
      String(u).includes('elevate/begin'),
    )
    expect(elevateCalls.length).toBe(2)
  })
})

// ── Accessibility: no click-outside dismissal ─────────────────────────────────

describe('StepUpModal — security constraints', () => {
  it('clicking the backdrop does NOT call onCancel', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
    const onCancel = vi.fn()
    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername={null}
        onSuccess={vi.fn()}
        onCancel={onCancel}
      />,
    )

    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    // Click directly on the overlay element (not a button inside).
    act(() => screen.getByTestId('step-up-overlay').click())
    expect(onCancel).not.toHaveBeenCalled()
  })

  it('renders with role=dialog and aria-modal=true', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
    render(
      <StepUpModal
        request={defaultRequest}
        principalUsername={null}
        onSuccess={vi.fn()}
        onCancel={vi.fn()}
      />,
    )
    await waitFor(() => screen.getByRole('dialog'))
    expect(screen.getByRole('dialog')).toHaveAttribute('aria-modal', 'true')
  })
})

// ── A replay with no answer ───────────────────────────────────────────────────

describe('StepUpModal — the replayed request gets no answer', () => {
  const lost = new TypeError('Failed to fetch')

  /** The replay rejects the first `failures` times and answers `status` after that. */
  function arrange(failures = Number.POSITIVE_INFINITY, status = 200) {
    let replays = 0
    const get = vi.fn().mockResolvedValue(makePublicKeyCredential())
    vi.stubGlobal('navigator', { credentials: { get } })
    fetchMock.mockImplementation((url) => {
      const u = String(url)
      if (u.includes('presence/begin')) return Promise.resolve(jsonResponse(200, envelope(MOCK_BEGIN_OPTIONS)))
      if (u.includes('presence/finish')) return Promise.resolve(jsonResponse(200, envelope({ presence_token: 't' })))
      return ++replays <= failures ? Promise.reject(lost) : Promise.resolve(jsonResponse(status))
    })
    const handlers = { onSuccess: vi.fn(), onCancel: vi.fn(), onOutcomeUnknown: vi.fn() }
    render(<StepUpModal request={defaultRequest} principalUsername={null} {...handlers} />)
    return { ...handlers, get }
  }

  async function verify() {
    const button = await screen.findByTestId('step-up-verify-btn')
    act(() => button.click())
  }

  it('says the action may have been carried out and closes with the network error', async () => {
    const { onSuccess, onCancel, onOutcomeUnknown } = arrange()
    await verify()
    expect(await screen.findByTestId('step-up-error')).toHaveTextContent(
      'No answer arrived, so the action may have been carried out.',
    )
    const close = screen.getByTestId('step-up-cancel-btn')
    expect(close).toHaveTextContent('Close — the outcome is unknown')
    act(() => close.click())
    expect(onOutcomeUnknown).toHaveBeenCalledWith(lost)
    expect(onCancel).not.toHaveBeenCalled()
    expect(onSuccess).not.toHaveBeenCalled()
  })

  it('still says so after a new challenge and a cancelled gesture', async () => {
    const { onCancel, onOutcomeUnknown, get } = arrange()
    await verify()
    const retry = await screen.findByTestId('step-up-retry-btn')
    get.mockRejectedValue(new DOMException('no', 'NotAllowedError'))
    act(() => retry.click())
    await screen.findByTestId('step-up-verify-btn')
    expect(screen.getByTestId('step-up-cancel-btn')).toHaveTextContent('the outcome is unknown')
    await verify()
    await screen.findByTestId('step-up-retry-btn')
    expect(screen.getByTestId('step-up-error')).toHaveTextContent('may have been carried out')
    expect(screen.getByTestId('step-up-error')).toHaveTextContent('Verification cancelled')
    act(() => screen.getByTestId('step-up-cancel-btn').click())
    expect(onOutcomeUnknown).toHaveBeenCalledWith(lost)
    expect(onCancel).not.toHaveBeenCalled()
  })

  it('stays unknown when the second replay is refused with a 401', async () => {
    const { onSuccess, onOutcomeUnknown } = arrange(1, 401)
    await verify()
    const retry = await screen.findByTestId('step-up-retry-btn')
    act(() => retry.click())
    await verify()
    await waitFor(() => expect(onOutcomeUnknown).toHaveBeenCalledWith(lost))
    expect(onSuccess).not.toHaveBeenCalled()
  })

  it('hands over the answer when trying again gets one', async () => {
    const { onSuccess } = arrange(1)
    await verify()
    const retry = await screen.findByTestId('step-up-retry-btn')
    act(() => retry.click())
    await verify()
    await waitFor(() => expect(onSuccess).toHaveBeenCalledTimes(1))
    expect(followsLostReplay(onSuccess.mock.calls[0]![0] as Response)).toBe(true)
  })

  it('hands over a refusal of a later replay, marked as following a lost one', async () => {
    const { onSuccess, onOutcomeUnknown } = arrange(1, 503)
    await verify()
    const retry = await screen.findByTestId('step-up-retry-btn')
    act(() => retry.click())
    await verify()
    await waitFor(() => expect(onSuccess).toHaveBeenCalledTimes(1))
    const handedOver = onSuccess.mock.calls[0]![0] as Response
    expect(handedOver.status).toBe(503)
    expect(followsLostReplay(handedOver)).toBe(true)
    expect(onOutcomeUnknown).not.toHaveBeenCalled()
  })

  it('does not mark an answer when no replay was lost', async () => {
    const { onSuccess } = arrange(0, 503)
    await verify()
    await waitFor(() => expect(onSuccess).toHaveBeenCalledTimes(1))
    expect(followsLostReplay(onSuccess.mock.calls[0]![0] as Response)).toBe(false)
  })
})
