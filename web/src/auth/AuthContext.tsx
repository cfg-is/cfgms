// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * In-memory session state (Story #2495, security A7.2).
 *
 * The signed-in principal lives in React context ONLY — never in web
 * storage (enforced by a source-scan test), never in a cookie readable by
 * JS. The one exception is the session's absolute expiry timestamp
 * (Story #4597): non-secret, informational, kept in sessionStorage so the
 * user menu can still show the time left after a reload. A page reload
 * starts signedOut; on mount the provider reads the session's own principal
 * from GET /api/v1/web/session, which restores principal, expiry and
 * signedIn, or (401) leaves the user signed out.
 *
 * Step-up (Story #2786, ADR-021 Decision 6): when apiFetch receives a 401 +
 * WWW-Authenticate: CFGMS-StepUp, the onStepUpRequired listener fires and
 * the AuthProvider renders a StepUpModal over the current view. The operator's
 * AuthStatus stays 'signedIn' throughout — this is not a session expiry.
 * On successful assertion the original request is retried; on cancel/failure
 * the operator returns to the prior view still signed in. Closing the
 * modal after a replay that got no answer rejects the original request with the
 * network error instead.
 *
 * Passkey login (Story #2993, ADR-021 Amendment 1): the login() function
 * performs the full WebAuthn discoverable-credential ceremony internally
 * (begin → credentials.get → finish), establishing AssuranceStrong directly.
 */
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import {
  fetchWebSession,
  passkeyLoginBeginRequest,
  passkeyLoginFinishRequest,
  logoutRequest,
  onSessionConfirmed,
  onSessionExpired,
  onStepUpRequired,
  onTenantCrossingRequired,
  replayRequest,
  type AssertionJSON,
  type PasskeyLoginOptions,
  type StepUpRequest,
  type TenantCrossingRequest,
} from '../api/client.ts'
import Login from '../pages/Login.tsx'
import StepUpModal from './StepUpModal.tsx'
import CrossingPrompt from '../tenants/CrossingPrompt.tsx'

// ── base64url helpers (same as StepUpModal.tsx — both need WebAuthn conversions) ──

function b64uToBytes(b64u: string): Uint8Array<ArrayBuffer> {
  const padded = b64u + '='.repeat((4 - (b64u.length % 4)) % 4)
  const base64 = padded.replace(/-/g, '+').replace(/_/g, '/')
  return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0))
}

function bytesToB64u(buf: ArrayBuffer | ArrayBufferLike): string {
  const bytes = new Uint8Array(buf)
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
}

function toBrowserOptions(opts: PasskeyLoginOptions): PublicKeyCredentialRequestOptions {
  const pk = opts.publicKey
  return {
    challenge: b64uToBytes(pk.challenge),
    timeout: pk.timeout,
    rpId: pk.rpId,
    userVerification: pk.userVerification,
    allowCredentials: pk.allowCredentials?.map((c) => ({
      type: 'public-key' as const,
      id: b64uToBytes(c.id),
      transports: c.transports as AuthenticatorTransport[] | undefined,
    })),
  }
}

function toAssertionJSON(cred: PublicKeyCredential): AssertionJSON {
  const resp = cred.response as AuthenticatorAssertionResponse
  return {
    id: cred.id,
    rawId: bytesToB64u(cred.rawId),
    response: {
      authenticatorData: bytesToB64u(resp.authenticatorData),
      clientDataJSON: bytesToB64u(resp.clientDataJSON),
      signature: bytesToB64u(resp.signature),
      userHandle: resp.userHandle !== null ? bytesToB64u(resp.userHandle) : null,
    },
    type: 'public-key',
    clientExtensionResults: {},
  }
}

// ── Auth context types ────────────────────────────────────────────────────────

export interface Principal {
  username: string
  tenantId: string // Issue #2919: empty string means root scope; populated on login
  rootScope: boolean // Issue #3131: true only for principals explicitly marked root-scoped (ADR-025 A2.1)
  expiresAt: number | null // session absolute expiry, epoch ms; null when unknown (Story #4597)
}

/** Reads the persisted session expiry; a missing, malformed or past value is unknown (null). */
function loadStoredExpiry(): number | null {
  try {
    const raw = sessionStorage.getItem('cfgms.session.expiresAt')
    if (raw === null) return null
    const ms = Number(raw)
    if (!Number.isFinite(ms) || ms <= Date.now()) {
      sessionStorage.removeItem('cfgms.session.expiresAt')
      return null
    }
    return ms
  } catch {
    return null
  }
}

function storeExpiry(ms: number | null): void {
  try {
    if (ms === null) sessionStorage.removeItem('cfgms.session.expiresAt')
    else sessionStorage.setItem('cfgms.session.expiresAt', String(ms))
  } catch {
    // Storage unavailable: the line is simply omitted after a reload.
  }
}

/**
 * signedOut — fresh visit (mockup "signin" state)
 * invalid   — last login attempt was rejected (mockup "invalid"/"no passkey" state)
 * expired   — a plain 401 dropped the session (mockup "expired" state)
 * paused    — the controller is pausing changes: it refused to check the session or
 *             to sign in, so it is not known whether a session is still live
 * signedIn  — authenticated
 *
 * Step-up is NOT a new AuthStatus value: the operator remains 'signedIn'
 * while the step-up modal is visible, because their existing session is intact.
 */
export type AuthStatus = 'signedOut' | 'invalid' | 'expired' | 'paused' | 'signedIn'

export interface AuthValue {
  status: AuthStatus
  principal: Principal | null
  /**
   * Session absolute expiry (epoch ms), or null when unknown. Unlike
   * principal it survives a page reload via sessionStorage (Story #4597).
   */
  expiresAt: number | null
  /**
   * True from initial mount until the first apiFetch response resolves
   * (success or 401). RequireAuth uses this to render children optimistically
   * on first load so the route's own data call can act as the session probe
   * (Story #2933, #2495 no-dedicated-probe constraint).
   */
  probing: boolean
  /**
   * Attempt passkey sign-in (Issue #2993, ADR-021 Amendment 1). Performs the
   * full WebAuthn discoverable-credential ceremony: begin → credentials.get →
   * finish. An optional username scopes to a specific account; omitting it
   * starts a usernameless (discoverable) ceremony. Resolves true on success.
   */
  login: (username?: string, signal?: AbortSignal) => Promise<boolean>
  /**
   * End the session. Resolves true once signed out; false, with the state
   * unchanged, when the controller is pausing changes and refused the logout.
   */
  logout: () => Promise<boolean>
}

const AuthContext = createContext<AuthValue | null>(null)

interface StepUpState {
  request: StepUpRequest
  resolve: (response: Response | null) => void
  /** Fails the request: its replay got no answer. */
  reject: (cause: unknown) => void
}

interface CrossingState {
  request: TenantCrossingRequest
  resolve: (response: Response | null) => void
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>('signedOut')
  const [principal, setPrincipal] = useState<Principal | null>(null)
  const [expiresAt, setExpiresAt] = useState<number | null>(loadStoredExpiry)
  const [stepUpState, setStepUpState] = useState<StepUpState | null>(null)
  const [crossingState, setCrossingState] = useState<CrossingState | null>(null)
  // probingRef gates onSessionConfirmed (resolve the initial probe once).
  // sessionEstablishedRef tracks whether a real session has been confirmed
  // (explicit login OR probe success) — only then does a 401 mean 'expired'
  // rather than 'signedOut'. Both avoid stale-closure without mutating during
  // render (react-hooks/refs constraint).
  const probingRef = useRef(true)
  const sessionEstablishedRef = useRef(false)
  // loginSucceededRef: an explicit login() succeeded, so a late result of the
  // mount-time session read must not override it.
  const loginSucceededRef = useRef(false)
  const [probing, setProbing] = useState(true)

  useEffect(() => {
    onSessionExpired(() => {
      setPrincipal(null)
      setExpiresAt(null)
      storeExpiry(null)
      // A 401 only means a mid-session drop if a session was actually
      // established (login or probe confirmed). Probe-phase 401s — including
      // concurrent ones — leave status as signedOut (ADR-018 §4).
      if (sessionEstablishedRef.current) {
        setStatus('expired')
      }
      probingRef.current = false
      setProbing(false)
    })
    onSessionConfirmed(() => {
      // First non-401 response after mount: the session cookie is valid.
      if (probingRef.current) {
        probingRef.current = false
        setProbing(false)
        sessionEstablishedRef.current = true
        setStatus('signedIn')
      }
    })
    onStepUpRequired(
      (req) =>
        new Promise<Response | null>((resolve, reject) => {
          setStepUpState({ request: req, resolve, reject })
        }),
    )
    onTenantCrossingRequired(
      (req) =>
        new Promise<Response | null>((resolve) => {
          setCrossingState({ request: req, resolve })
        }),
    )
    // Restore the principal of an existing session (page reload, deep link).
    // Through apiFetch: a plain 401 takes the session-expired path above, a
    // valid session fires onSessionConfirmed.
    let cancelled = false
    function sessionUnconfirmed(next: AuthStatus) {
      // The session could not be read (server error, network failure, a body
      // without a principal): never treat the caller as signed in without
      // knowing who they are.
      if (cancelled || loginSucceededRef.current) return
      sessionEstablishedRef.current = false
      probingRef.current = false
      setProbing(false)
      setPrincipal(null)
      setStatus(next)
    }
    fetchWebSession().then(
      (result) => {
        if (cancelled || loginSucceededRef.current) return
        if (result.ok) {
          sessionEstablishedRef.current = true
          probingRef.current = false
          setProbing(false)
          setPrincipal({
            username: result.username,
            tenantId: result.tenantId,
            rootScope: result.rootScope,
            expiresAt: result.expiresAt,
          })
          setExpiresAt(result.expiresAt)
          storeExpiry(result.expiresAt)
          setStatus('signedIn')
        } else if (result.status !== 401) {
          sessionUnconfirmed(result.paused ? 'paused' : 'signedOut')
        }
      },
      () => sessionUnconfirmed('signedOut'),
    )
    return () => {
      cancelled = true
      onSessionExpired(null)
      onSessionConfirmed(null)
      onStepUpRequired(null)
      onTenantCrossingRequired(null)
    }
  }, [])

  const login = useCallback(async (username?: string, signal?: AbortSignal) => {
    // Explicit login commits us out of the probe phase regardless of outcome.
    probingRef.current = false
    setProbing(false)

    // Step 1: obtain the WebAuthn challenge (pre-session CSRF checked by server).
    const beginResult = await passkeyLoginBeginRequest(username)
    if (!beginResult.ok || beginResult.options === undefined) {
      setPrincipal(null)
      setStatus(beginResult.paused ? 'paused' : 'invalid')
      return false
    }

    // A cancel during the begin round-trip must not open the passkey prompt.
    if (signal?.aborted) {
      setPrincipal(null)
      setStatus('signedOut')
      return false
    }

    // Step 2: invoke the browser's WebAuthn assertion ceremony.
    let rawCred: Credential | null = null
    try {
      rawCred = await navigator.credentials.get({
        publicKey: toBrowserOptions(beginResult.options),
        signal,
      })
    } catch {
      // User cancel (signal aborted → AbortError/NotAllowedError): back to
      // the signed-out state, not the "invalid" banner.
      if (signal?.aborted) {
        setPrincipal(null)
        setStatus('signedOut')
        return false
      }
      // NotAllowedError (user cancelled) or any other authenticator error.
      setPrincipal(null)
      setStatus('invalid')
      return false
    }

    // navigator.credentials.get({ publicKey }) should always return a
    // PublicKeyCredential, but the return type is Credential | null.
    if (rawCred === null || rawCred.type !== 'public-key') {
      setPrincipal(null)
      setStatus('invalid')
      return false
    }

    // Step 3: send the assertion to the server; server issues a session at
    // AssuranceStrong (ADR-021 Decision 3) and returns the resolved username.
    const result = await passkeyLoginFinishRequest(toAssertionJSON(rawCred as PublicKeyCredential))
    if (result.ok) {
      sessionEstablishedRef.current = true
      loginSucceededRef.current = true
      setPrincipal({
        username: result.username,
        tenantId: result.tenantId,
        rootScope: result.rootScope,
        expiresAt: result.expiresAt,
      })
      setExpiresAt(result.expiresAt)
      storeExpiry(result.expiresAt)
      setStatus('signedIn')
      return true
    }
    setPrincipal(null)
    setStatus(result.paused ? 'paused' : 'invalid')
    return false
  }, [])

  const logout = useCallback(async () => {
    if (!(await logoutRequest())) return false
    loginSucceededRef.current = false
    setPrincipal(null)
    setExpiresAt(null)
    storeExpiry(null)
    setStatus('signedOut')
    // After an explicit logout the probe phase is over and the session is gone:
    // show the login screen immediately rather than rendering protected content.
    sessionEstablishedRef.current = false
    probingRef.current = false
    setProbing(false)
    return true
  }, [])

  const value = useMemo(
    () => ({ status, principal, expiresAt, probing, login, logout }),
    [status, principal, expiresAt, probing, login, logout],
  )

  function handleStepUpSuccess(response: Response) {
    const state = stepUpState
    setStepUpState(null)
    state?.resolve(response)
  }

  function handleStepUpCancel() {
    const state = stepUpState
    setStepUpState(null)
    state?.resolve(null)
  }

  function handleStepUpUnknown(cause: unknown) {
    const state = stepUpState
    setStepUpState(null)
    state?.reject(cause)
  }

  function handleCrossingGranted() {
    const state = crossingState
    setCrossingState(null)
    if (state === null) return
    // The crossing is open: replay the challenged request once; its response
    // (even a still-failing one) goes back to the caller without re-prompting.
    replayRequest(state.request.path, state.request.init).then(state.resolve, () => state.resolve(null))
  }

  function handleCrossingCancel() {
    const state = crossingState
    setCrossingState(null)
    state?.resolve(null)
  }

  return (
    <AuthContext.Provider value={value}>
      {children}
      {crossingState !== null && (
        <CrossingPrompt
          tenantId={crossingState.request.tenantId}
          reasonCategories={crossingState.request.reasonCategories}
          onGranted={handleCrossingGranted}
          onCancel={handleCrossingCancel}
        />
      )}
      {stepUpState !== null && (
        <StepUpModal
          request={stepUpState.request}
          principalUsername={principal?.username ?? null}
          onSuccess={handleStepUpSuccess}
          onCancel={handleStepUpCancel}
          onOutcomeUnknown={handleStepUpUnknown}
        />
      )}
    </AuthContext.Provider>
  )
}

export function useAuth(): AuthValue {
  const value = useContext(AuthContext)
  if (value === null) {
    throw new Error('useAuth must be used within an AuthProvider')
  }
  return value
}

/**
 * Route guard: renders children when signed in, or during the initial probe
 * (probing=true, signedOut) so the route's first data call can act as the
 * session probe. Falls back to the login screen for invalid/expired or once
 * the probe resolves unauthenticated. (Story #2933)
 */
export function RequireAuth({ children }: { children: ReactNode }) {
  const { status, probing } = useAuth()
  if (status === 'signedIn' || (probing && status === 'signedOut')) {
    return <>{children}</>
  }
  return <Login />
}
