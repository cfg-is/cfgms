// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * API client for the controller REST API (Story #2495, ADR-018).
 *
 * Session model (cookie transport):
 *  - The session cookie is HttpOnly — this module NEVER reads or names it
 *    (enforced by a source-scan test); the browser attaches it automatically
 *    via `credentials: 'same-origin'`.
 *  - `__Host-cfgms_csrf` is JS-readable by design; its value is echoed as the
 *    `X-CSRF-Token` header on every unsafe-method request (double-submit).
 *  - `__Host-cfgms_csrf_pre` is the single-use pre-session token that gates the
 *    login POST itself; obtained from GET /api/v1/web/csrf.
 *  - Any 401 on a normal API call means the session is gone (idle/absolute
 *    expiry or revocation) — a central listener drops the app to the login
 *    screen in its "session expired" state (ADR-018 §4). Login and logout
 *    requests are exempt: a 401 there is not an expired session.
 *  - A 401 with WWW-Authenticate: CFGMS-StepUp is NOT a session expiry —
 *    it is a step-up challenge (ADR-021 Decision 6). The onStepUpRequired
 *    listener handles it; the session-expired listener is NOT fired.
 *  - The exception is the CFGMS-StepUp challenge whose required token is
 *    tenant-crossing (a root read of an MSP needing a crossing): a passkey proof
 *    cannot satisfy it, so it goes to the onTenantCrossingRequired listener.
 */

const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

export const csrfCookieSession = '__Host-cfgms_csrf'
const csrfCookiePre = '__Host-cfgms_csrf_pre'
const csrfHeader = 'X-CSRF-Token'

/** Read a (non-HttpOnly) cookie value; null when absent. */
function readCookie(name: string): string | null {
  for (const pair of document.cookie.split(';')) {
    const eq = pair.indexOf('=')
    if (eq === -1) continue
    if (pair.slice(0, eq).trim() === name) {
      return decodeURIComponent(pair.slice(eq + 1).trim())
    }
  }
  return null
}

type SessionExpiredListener = () => void
let sessionExpiredListener: SessionExpiredListener | null = null

/**
 * Register the central session-expired handler (or clear it with null).
 * The AuthProvider owns this; it fires on any plain 401 from apiFetch
 * (i.e. a 401 without WWW-Authenticate: CFGMS-StepUp).
 */
export function onSessionExpired(listener: SessionExpiredListener | null): void {
  sessionExpiredListener = listener
}

type SessionConfirmedListener = () => void
let sessionConfirmedListener: SessionConfirmedListener | null = null

/**
 * Register the central session-confirmed handler (or clear it with null).
 * The AuthProvider owns this; it fires on any non-401 response from apiFetch,
 * signalling that the session cookie is valid (Story #2933).
 */
export function onSessionConfirmed(listener: SessionConfirmedListener | null): void {
  sessionConfirmedListener = listener
}

/**
 * Context carried to the step-up listener on a CFGMS-StepUp 401.
 * Includes the original request so the modal can retry it after a successful
 * assertion ceremony (ADR-021 Decision 6).
 */
export interface StepUpRequest {
  /** Original fetch path. */
  path: string
  /** Original fetch init (method, headers, body). */
  init: RequestInit
  /** True when WWW-Authenticate: CFGMS-StepUp includes presence="required". */
  presenceRequired: boolean
  /** Permission ID from the challenge's permission="..." parameter; '' when absent. */
  permission: string
}

/**
 * The listener receives the original request and returns a Promise that resolves
 * with the retry Response on success, or null on cancel / assertion failure.
 * Returning null causes apiFetch to return the original 401 response without
 * firing the session-expired listener (the operator stays signed in).
 */
type StepUpRequiredListener = (req: StepUpRequest) => Promise<Response | null>
let stepUpRequiredListener: StepUpRequiredListener | null = null

/**
 * Register the central step-up handler (or clear it with null).
 * The AuthProvider owns this (Story #2786).
 */
export function onStepUpRequired(listener: StepUpRequiredListener | null): void {
  stepUpRequiredListener = listener
  if (listener === null) {
    // Clear any dangling in-progress slot when the provider unmounts.
    stepUpCeremonyDone = null
  }
}

// Answers to a replay that followed a replay of the same request with no answer.
const answersAfterLostReplay = new WeakSet<Response>()

/** The step-up modal marks the answer it hands over after a replay that got none. */
export function markAnswerAfterLostReplay(response: Response): void {
  answersAfterLostReplay.add(response)
}

/**
 * True when the same request was sent before this answer and got no answer, so a
 * refusal here does not say that the request was never carried out.
 */
export function followsLostReplay(response: Response): boolean {
  return answersAfterLostReplay.has(response)
}

/** Required token of the CFGMS-StepUp challenge that asks for a tenant crossing. */
const tenantCrossingToken = 'tenant-crossing'

/**
 * Context carried to the crossing listener on a tenant-crossing 401. The tenant
 * ID is parsed from the challenge body's break_glass_endpoint.
 */
export interface TenantCrossingRequest {
  /** Original fetch path. */
  path: string
  /** Original fetch init (method, headers, body). */
  init: RequestInit
  /** Tenant the break-glass endpoint of the challenge names. */
  tenantId: string
  /** Break-glass reason categories the controller accepts. */
  reasonCategories: string[]
}

/**
 * Resolves with the retried Response once a crossing is open, or null on cancel
 * (apiFetch then returns the original 401 without firing session-expired).
 */
type TenantCrossingListener = (req: TenantCrossingRequest) => Promise<Response | null>
let tenantCrossingListener: TenantCrossingListener | null = null

/** Register the central tenant-crossing handler (or clear it with null). */
export function onTenantCrossingRequired(listener: TenantCrossingListener | null): void {
  tenantCrossingListener = listener
  if (listener === null) {
    tenantCrossingPromptDone = null
  }
}

// Concurrent crossing deduplication, same shape as the step-up slot below: one
// prompt at a time, later 401s wait for it and then retry once.
let tenantCrossingPromptDone: Promise<void> | null = null

const breakGlassEndpointPattern = /^\/api\/v1\/tenants\/([^/]+)\/break-glass$/

/** Reads the tenant ID and reason categories from a crossing challenge body; null when malformed. */
async function parseCrossingChallenge(
  response: Response,
): Promise<{ tenantId: string; reasonCategories: string[] } | null> {
  try {
    const body = (await response.clone().json()) as Record<string, unknown>
    const endpoint = body.break_glass_endpoint
    if (typeof endpoint !== 'string') return null
    const match = breakGlassEndpointPattern.exec(endpoint)
    if (match === null) return null
    const reasonCategories = Array.isArray(body.reason_categories)
      ? body.reason_categories.filter((c): c is string => typeof c === 'string')
      : []
    return { tenantId: decodeURIComponent(match[1]!), reasonCategories }
  } catch {
    return null
  }
}

/** Replays a request with a fresh CSRF header; used by listeners after their gate opens. */
export function replayRequest(path: string, init: RequestInit): Promise<Response> {
  const headers = new Headers(init.headers)
  if (UNSAFE_METHODS.has((init.method ?? 'GET').toUpperCase())) {
    const csrf = readCookie(csrfCookieSession)
    if (csrf !== null) headers.set(csrfHeader, csrf)
  }
  return fetch(path, { ...init, headers, credentials: 'same-origin' })
}

// Concurrent step-up deduplication (Story #2967, ADR-021 Decision 6).
// If two requests from the same tab simultaneously receive a CFGMS-StepUp 401,
// only the first starts the ceremony. Subsequent callers wait for it to finish,
// then retry with a fresh CSRF header. Resolves once the ceremony completes
// (regardless of success/failure) so waiters can attempt one more retry.
let stepUpCeremonyDone: Promise<void> | null = null

/** Response headers naming the stewards a fleet selection left out as undecided, one for each reason. */
const stewardsUndecidedHeaders = ['X-Stewards-Undecided', 'X-Stewards-Undecided-Tags']

/** What cannot be read of a steward that a fleet selection left out. */
export type UndecidedReason = 'dna_unreadable' | 'tags_unreadable'

/** Stewards a fleet selection left out because what decides the selector cannot be read. */
export interface UndecidedStewards {
  reason: UndecidedReason
  /** Number of all of them. */
  count: number
  /** The IDs the controller listed, which can be fewer than count. */
  stewardIds: string[]
}

/** Reads a header value; null when it is absent, malformed or gives a reason not known here. */
function parseUndecidedStewards(value: string | null): UndecidedStewards | null {
  if (value === null) return null
  try {
    const body = JSON.parse(value) as Record<string, unknown> | null
    const count = body?.count
    const ids = body?.steward_ids
    const reason = body?.reason
    if ((reason !== 'dna_unreadable' && reason !== 'tags_unreadable') || !Array.isArray(ids)) return null
    if (typeof count !== 'number' || !Number.isInteger(count) || count < 1 || count < ids.length) return null
    return { reason, count, stewardIds: ids.filter((id): id is string => typeof id === 'string') }
  } catch {
    return null
  }
}

/**
 * isAction is true when the request had an unsafe method. That covers a fleet question and
 * a selector resolve too: both are sent for one answer that is then not complete.
 */
type StewardsUndecidedListener = (undecided: UndecidedStewards[], isAction: boolean) => void
let stewardsUndecidedListener: StewardsUndecidedListener | null = null

/** Register the central undecided-stewards listener (or clear it with null). The app shell owns this. */
export function onStewardsUndecided(listener: StewardsUndecidedListener | null): void {
  stewardsUndecidedListener = listener
}

/**
 * Tells the listener about the stewards an answer names as undecided, one report for each
 * reason, and returns the answer. It is synchronous: apiFetch callers see the same timing with or without it.
 */
function noteUndecidedStewards(response: Response, method: string): Response {
  const undecided = stewardsUndecidedHeaders
    .map((header) => parseUndecidedStewards(response.headers?.get(header) ?? null))
    .filter((report) => report !== null)
  if (undecided.length > 0) stewardsUndecidedListener?.(undecided, UNSAFE_METHODS.has(method))
  return response
}

/**
 * Fetch wrapper for all cookie-authenticated API calls.
 * Same-origin credentials, automatic CSRF header on unsafe methods,
 * central 401 → session-expired handling, and CFGMS-StepUp 401 → step-up
 * listener dispatch (Story #2786, ADR-021 Decision 6).
 */
export async function apiFetch(
  path: string,
  init: RequestInit = {},
): Promise<Response> {
  const method = (init.method ?? 'GET').toUpperCase()
  const headers = new Headers(init.headers)
  if (UNSAFE_METHODS.has(method)) {
    const cookieValue = readCookie(csrfCookieSession)
    if (cookieValue !== null) {
      headers.set(csrfHeader, cookieValue)
    }
  }
  const response = await fetch(path, {
    ...init,
    headers,
    credentials: 'same-origin',
  })
  if (response.status === 401) {
    const wwwAuth = response.headers.get('WWW-Authenticate') ?? ''
    if (wwwAuth.startsWith('CFGMS-StepUp') && wwwAuth.includes(`required="${tenantCrossingToken}"`)) {
      // Crossing challenge: the session is intact, so session-expired never fires.
      if (tenantCrossingPromptDone !== null) {
        await tenantCrossingPromptDone
        return noteUndecidedStewards(await replayRequest(path, { ...init, headers }), method)
      }
      if (tenantCrossingListener !== null) {
        // Claim the slot before the first await so concurrent 401s see it.
        let promptDone!: () => void
        tenantCrossingPromptDone = new Promise<void>((r) => { promptDone = r })
        try {
          const challenge = await parseCrossingChallenge(response)
          if (challenge === null) return response
          const retryResponse = await tenantCrossingListener({ path, init, ...challenge })
          // Cap: whatever the listener resolved is returned, never re-prompted.
          return noteUndecidedStewards(retryResponse ?? response, method)
        } finally {
          tenantCrossingPromptDone = null
          promptDone()
        }
      }
      return response
    }
    if (wwwAuth.startsWith('CFGMS-StepUp')) {
      // Step-up challenge: NEVER fire session-expired regardless of listener state.
      // A CFGMS-StepUp 401 means the operator's session is intact but needs a
      // higher assurance proof — the operator is NOT signed out (ADR-021 Decision 6).

      // Concurrent dedup: a ceremony is already running from another simultaneous
      // request in this tab. Wait for it to finish, then retry this request once
      // with a fresh CSRF header. Cap: if the retry is STILL a 401, return it
      // directly — never start a second ceremony for the same original request.
      if (stepUpCeremonyDone !== null) {
        await stepUpCeremonyDone
        const dedupeHeaders = new Headers(headers)
        if (UNSAFE_METHODS.has(method)) {
          const freshCsrf = readCookie(csrfCookieSession)
          if (freshCsrf !== null) dedupeHeaders.set(csrfHeader, freshCsrf)
        }
        return noteUndecidedStewards(await fetch(path, { ...init, headers: dedupeHeaders, credentials: 'same-origin' }), method)
      }

      if (stepUpRequiredListener !== null) {
        // Claim the in-progress slot before awaiting so concurrent 401s see it.
        let ceremonyDone!: () => void
        stepUpCeremonyDone = new Promise<void>((r) => { ceremonyDone = r })
        try {
          const retryResponse = await stepUpRequiredListener({
            path,
            init,
            presenceRequired: wwwAuth.includes('presence="required"'),
            permission: /permission="([^"]*)"/.exec(wwwAuth)?.[1] ?? '',
          })
          // Cap: return whatever the listener resolved (including a failed 401) —
          // never re-enter the step-up handler for this apiFetch call.
          return noteUndecidedStewards(retryResponse ?? response, method)
        } finally {
          // Signal waiters before clearing the slot so they see the resolved promise.
          stepUpCeremonyDone = null
          ceremonyDone()
        }
      }
      // No listener registered: return the 401 without firing session-expired.
      return response
    }
    // Plain 401 (no step-up header): session is gone.
    sessionExpiredListener?.()
    return response
  }
  // Non-401 response: the session cookie is valid (or there is no session guard on
  // this endpoint). Signal to AuthProvider that the probe resolved successfully.
  sessionConfirmedListener?.()
  return noteUndecidedStewards(response, method)
}

/**
 * True when the controller refused the request because it is pausing changes
 * (503 CHANGES_PAUSED): nothing was carried out, a session stays as it was, and
 * the request can be sent again. Reads the body of a 503.
 */
async function changesPaused(response: Response): Promise<boolean> {
  if (response.status !== 503) return false
  try {
    const body = (await response.json()) as { error?: { code?: unknown } } | null
    return body?.error?.code === 'CHANGES_PAUSED'
  } catch {
    return false
  }
}

export interface LoginResult {
  ok: boolean
  status: number
  paused?: boolean // on a failure: refused because the controller is pausing changes
  username: string  // authenticated principal from the server (Issue #2993)
  tenantId: string  // Issue #2919: empty string means root scope
  rootScope: boolean // Issue #2919: true when tenantId is "" by explicit grant
  expiresAt: number | null // session absolute expiry, epoch ms; null when the server did not report one (Issue #4597)
}

/**
 * WebAuthn assertion JSON sent to POST /api/v1/web/passkey/login/finish.
 * go-webauthn/webauthn serialises challenge + credential IDs as raw base64url
 * strings; the browser's PublicKeyCredential API uses ArrayBuffer — conversion
 * is done in AuthContext before calling this.
 */
export interface AssertionJSON {
  id: string
  rawId: string
  response: {
    authenticatorData: string
    clientDataJSON: string
    signature: string
    userHandle: string | null
  }
  type: 'public-key'
  clientExtensionResults: Record<string, unknown>
}

/** Passkey challenge options returned by POST /api/v1/web/passkey/login/begin. */
export interface PasskeyLoginOptions {
  publicKey: {
    challenge: string
    timeout?: number
    rpId?: string
    allowCredentials?: Array<{
      type: 'public-key'
      id: string
      transports?: string[]
    }>
    userVerification?: UserVerificationRequirement
  }
}

export interface PasskeyBeginResult {
  ok: boolean
  status: number
  paused?: boolean // on a failure: refused because the controller is pausing changes
  options?: PasskeyLoginOptions
}

/**
 * Passkey login begin pre-flight + POST (Issue #2993 / ADR-021 Amendment 1).
 * Obtains the pre-session CSRF token from GET /api/v1/web/csrf (delivered as
 * the `__Host-cfgms_csrf_pre` cookie), then echoes it as `X-CSRF-Token` on the begin
 * POST. The optional username scopes to a specific account; omitting it starts
 * a discoverable (usernameless) ceremony. A 401 here is a CSRF failure, not
 * "session expired".
 */
export async function passkeyLoginBeginRequest(username?: string): Promise<PasskeyBeginResult> {
  const preflight = await fetch('/api/v1/web/csrf', {
    credentials: 'same-origin',
  })
  if (!preflight.ok) {
    return { ok: false, status: preflight.status }
  }
  const headers = new Headers({ 'Content-Type': 'application/json' })
  const preCookieValue = readCookie(csrfCookiePre)
  if (preCookieValue !== null) {
    headers.set(csrfHeader, preCookieValue)
  }
  const response = await fetch('/api/v1/web/passkey/login/begin', {
    method: 'POST',
    headers,
    credentials: 'same-origin',
    body: username ? JSON.stringify({ username }) : '{}',
  })
  if (!response.ok) {
    return { ok: false, status: response.status, paused: await changesPaused(response) }
  }
  const options = unwrapEnvelope<PasskeyLoginOptions>(await response.json())
  return { ok: true, status: response.status, options }
}

/**
 * Passkey login finish POST (Issue #2993). Sends the WebAuthn assertion to the
 * server; the `__Host-cfgms_passkey_ceremony` cookie (SameSite=Strict) provides CSRF
 * protection so no explicit CSRF header is required on this call.
 * Returns the authenticated principal's username and tenant scope on success.
 */
export async function passkeyLoginFinishRequest(assertion: AssertionJSON): Promise<LoginResult> {
  const response = await fetch('/api/v1/web/passkey/login/finish', {
    method: 'POST',
    headers: new Headers({ 'Content-Type': 'application/json' }),
    credentials: 'same-origin',
    body: JSON.stringify(assertion),
  })
  if (!response.ok) {
    return {
      ok: false,
      status: response.status,
      paused: await changesPaused(response),
      username: '',
      tenantId: '',
      rootScope: false,
      expiresAt: null,
    }
  }
  const principal = await readWebPrincipal(response)
  return { ok: true, status: response.status, ...principal.value }
}

/** The principal fields every web-principal response carries (login finish, GET /web/session). */
type WebPrincipalFields = Pick<LoginResult, 'username' | 'tenantId' | 'rootScope' | 'expiresAt'>

/**
 * Parses the PasskeyLoginFinishResponse body shared by the passkey login finish
 * and GET /api/v1/web/session (username, tenant_id, root_scope, expires_at) in
 * one place. `complete` is true only when the server supplied a username, a
 * tenant_id and a root_scope: a body that is not complete must not be taken as
 * a principal (an empty tenant_id means root).
 */
async function readWebPrincipal(
  response: Response,
): Promise<{ value: WebPrincipalFields; complete: boolean }> {
  const value: WebPrincipalFields = { username: '', tenantId: '', rootScope: false, expiresAt: null }
  let hasUsername = false
  let hasTenant = false
  let hasRootScope = false
  try {
    const body = (await response.json()) as Record<string, unknown>
    const data = body.data as Record<string, unknown> | undefined
    if (data !== undefined && data !== null) {
      if (typeof data.username === 'string') {
        value.username = data.username
        hasUsername = true
      }
      if (typeof data.tenant_id === 'string') {
        value.tenantId = data.tenant_id
        hasTenant = true
      }
      if (typeof data.root_scope === 'boolean') {
        value.rootScope = data.root_scope
        hasRootScope = true
      }
      if (typeof data.expires_at === 'string') {
        const ms = Date.parse(data.expires_at)
        if (!Number.isNaN(ms)) value.expiresAt = ms
      }
    }
  } catch {
    // Body parse is best-effort for login; the session read treats it as incomplete.
  }
  return { value, complete: hasUsername && hasTenant && hasRootScope }
}

/**
 * Reads the signed-in session's own principal (GET /api/v1/web/session). The
 * session cookie is HttpOnly, so this is how the console restores the principal
 * after a page reload or a deep link. Goes through apiFetch, so a plain 401 takes
 * the session-expired path and a valid session fires onSessionConfirmed. A 2xx
 * response without a complete principal is reported as not ok, never as root.
 */
export async function fetchWebSession(): Promise<LoginResult> {
  const response = await apiFetch('/api/v1/web/session')
  if (!response.ok) {
    return {
      ok: false,
      status: response.status,
      paused: await changesPaused(response),
      username: '',
      tenantId: '',
      rootScope: false,
      expiresAt: null,
    }
  }
  const principal = await readWebPrincipal(response)
  if (!principal.complete) {
    return { ok: false, status: response.status, username: '', tenantId: '', rootScope: false, expiresAt: null }
  }
  return { ok: true, status: response.status, ...principal.value }
}

/**
 * Returns the payload of a controller JSON response. Every handler answers
 * through the standard envelope `{ data, timestamp }` (Server.writeResponse);
 * an unwrapped body is accepted too, matching CliPresence (Issue #4505).
 */
export function unwrapEnvelope<T>(body: unknown): T {
  if (body !== null && typeof body === 'object' && 'data' in body) {
    return (body as { data: T }).data
  }
  return body as T
}

// ── Passkey enrollment (Issue #2966 / #2968) ─────────────────────────────────

/**
 * HTTP request header that carries the single-use enrollment magic-link token
 * for first-passkey enrollment. Must match the server constant (Issue #2966).
 */
const enrollmentTokenHeader = 'X-Enrollment-Token'

/**
 * WebAuthn creation options returned by POST /api/v1/web/passkey/enroll/begin.
 * go-webauthn/webauthn serialises challenge, user.id, and excludeCredentials
 * IDs as raw base64url strings; the browser expects ArrayBuffer.
 */
export interface PasskeyEnrollOptions {
  publicKey: {
    challenge: string
    rp: { id?: string; name: string }
    user: { id: string; name: string; displayName: string }
    pubKeyCredParams: Array<{ type: 'public-key'; alg: number }>
    timeout?: number
    excludeCredentials?: Array<{
      type: 'public-key'
      id: string
      transports?: string[]
    }>
    authenticatorSelection?: {
      authenticatorAttachment?: string
      requireResidentKey?: boolean
      residentKey?: string
      userVerification?: UserVerificationRequirement
    }
    attestation?: string
  }
}

export interface EnrollBeginResult {
  ok: boolean
  status: number
  options?: PasskeyEnrollOptions
}

/**
 * Serialized WebAuthn attestation response for POST /api/v1/web/passkey/enroll/finish.
 * go-webauthn/webauthn expects base64url-encoded attestationObject and clientDataJSON.
 */
export interface AttestationJSON {
  id: string
  rawId: string
  response: {
    attestationObject: string
    clientDataJSON: string
  }
  type: 'public-key'
  clientExtensionResults: Record<string, unknown>
}

export interface EnrollFinishResult {
  ok: boolean
  status: number
}

/**
 * Passkey enrollment begin POST (Issue #2968 / ADR-021 Amendment 1).
 * Validates the single-use magic-link token server-side and returns the
 * WebAuthn registration ceremony options. Uses raw fetch (not apiFetch)
 * because this endpoint is on the public router and the token IS the auth
 * credential — no session or CSRF cookie is required.
 *
 * Returns ok:false when the token is invalid (401), expired, or the server
 * is not configured for WebAuthn (503).
 */
export async function passkeyEnrollBeginRequest(token: string): Promise<EnrollBeginResult> {
  const response = await fetch('/api/v1/web/passkey/enroll/begin', {
    method: 'POST',
    headers: new Headers({ [enrollmentTokenHeader]: token }),
    credentials: 'same-origin',
  })
  if (!response.ok) {
    return { ok: false, status: response.status }
  }
  const options = unwrapEnvelope<PasskeyEnrollOptions>(await response.json())
  return { ok: true, status: response.status, options }
}

/**
 * Passkey enrollment finish POST (Issue #2968 / ADR-021 Amendment 1).
 * Sends the WebAuthn attestation to the server to complete registration.
 * Routes through apiFetch so the `onSessionConfirmed` listener fires on a
 * successful 201 response, establishing the session in AuthContext without a
 * dedicated probe call (same pattern as the fleet view's data call probe).
 *
 * Returns ok:true (201) on success; ok:false otherwise.
 * Callers must check ok before navigating — a non-401 error response still
 * triggers onSessionConfirmed (apiFetch fires it on any non-401), so the
 * caller is responsible for only navigating on genuine success.
 */
export async function passkeyEnrollFinishRequest(
  token: string,
  attestation: AttestationJSON,
): Promise<EnrollFinishResult> {
  const response = await apiFetch('/api/v1/web/passkey/enroll/finish', {
    method: 'POST',
    headers: new Headers({
      'Content-Type': 'application/json',
      [enrollmentTokenHeader]: token,
    }),
    body: JSON.stringify(attestation),
  })
  return { ok: response.ok, status: response.status }
}

// ── Browser-authenticated CLI login (Issue #3722 / Epic #3711) ──────────────────

/**
 * Status vocabulary for a lodged CLI login request, mirroring the controller's
 * pendingCliLoginRequest. "expired" is computed by the server from the request's
 * timestamp, never a value it persists.
 */
export type CliLoginRequestStatus = 'pending' | 'approved' | 'denied' | 'collected' | 'expired'

/**
 * A lodged CLI login request as read from GET /api/v1/cli-login/{id}. UserCode is a
 * confused-deputy guard, not a secret — safe to display, never the session token.
 */
export interface CliLoginRequestState {
  requestId: string
  status: CliLoginRequestStatus
  userCode: string
  expiresAt: string
}

export interface CliLoginReadResult {
  ok: boolean
  status: number
  request?: CliLoginRequestState
}

/**
 * Reads a lodged login request's status and user code (Issue #3722). This is the
 * confirmation screen's only way to learn the true code — the CLI never puts it in the
 * confirmation URL, only the request ID — so the operator has something to compare
 * against their terminal before confirming. Requires the same AssuranceStrong session
 * as approveCliLoginRequest; a 401 here is a genuine session absence/expiry, routed
 * through apiFetch's central handling like any other authenticated read.
 */
export async function getCliLoginRequest(id: string): Promise<CliLoginReadResult> {
  const response = await apiFetch(`/api/v1/cli-login/${encodeURIComponent(id)}`)
  if (!response.ok) {
    return { ok: false, status: response.status }
  }
  let request: CliLoginRequestState | undefined
  try {
    const body = (await response.json()) as Record<string, unknown>
    const data = body.data as Record<string, unknown> | undefined
    if (data !== undefined && data !== null) {
      request = {
        requestId: typeof data.request_id === 'string' ? data.request_id : '',
        status: (typeof data.status === 'string' ? data.status : 'pending') as CliLoginRequestStatus,
        userCode: typeof data.user_code === 'string' ? data.user_code : '',
        expiresAt: typeof data.expires_at === 'string' ? data.expires_at : '',
      }
    }
  } catch {
    // Body parse is best-effort; the caller treats a missing request as an error.
  }
  return { ok: true, status: response.status, request }
}

/**
 * Response shape from POST /api/v1/cli-login/{id}/approve. Deliberately has no field
 * for a session token or a certificate of any kind — the server's own response never
 * carries either (Issue #3721/#3722 [REQUIRED TEST]): the minted session token is
 * collected by the waiting CLI command over its own connection, never by this screen,
 * and no root-scope certificate grant is reachable from a cookie-authenticated caller
 * at all (that capability requires a certificate-authenticated caller — see the
 * approval story). This type's shape enforces that: there is nothing here to render,
 * store, or forward even by mistake.
 */
export interface ApproveCliLoginResult {
  ok: boolean
  status: number
  requestStatus?: string
  errorCode?: string
}

/**
 * Approves or denies a lodged login request (Issue #3722). userCode is always the
 * value read back from getCliLoginRequest, never operator-typed — sending back exactly
 * what this same-origin session was able to read is what makes the code check an
 * effective forged-request guard (a cross-site POST could not have read it first).
 * Never sends, requests, or renders a certificate of any kind.
 */
export async function approveCliLoginRequest(
  id: string,
  userCode: string,
  deny: boolean,
): Promise<ApproveCliLoginResult> {
  const response = await apiFetch(`/api/v1/cli-login/${encodeURIComponent(id)}/approve`, {
    method: 'POST',
    headers: new Headers({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ user_code: userCode, deny }),
  })
  if (!response.ok) {
    let errorCode: string | undefined
    try {
      const body = (await response.json()) as Record<string, unknown>
      const error = body.error as Record<string, unknown> | undefined
      if (error !== undefined && typeof error.code === 'string') errorCode = error.code
    } catch {
      // Body parse is best-effort.
    }
    return { ok: false, status: response.status, errorCode }
  }
  let requestStatus: string | undefined
  try {
    const body = (await response.json()) as Record<string, unknown>
    const data = body.data as Record<string, unknown> | undefined
    if (data !== undefined && typeof data.status === 'string') requestStatus = data.status
  } catch {
    // Body parse is best-effort.
  }
  return { ok: true, status: response.status, requestStatus }
}

// ── CLI presence relay (Issue #4287) ─────────────────────────────────────────────

export type CliPresenceRequestStatus = 'pending' | 'approved' | 'collected' | 'expired'

/**
 * A lodged CLI presence-relay request as read from GET /api/v1/cli-presence/{id}.
 *
 * permission/method/path/bodySha256 are the pending action's binding — the exact four
 * values the controller enforces against the retried request when the presence token is
 * presented (requirePermission's action-binding check). They are the consent text this
 * page renders: the response carries no caller-authored description, because a caller
 * that can bind one action and describe another can substitute a different action into
 * the admin's gesture (handlers_cli_presence.go). None of them is used to build the
 * WebAuthn ceremony calls, which name only the request id (see runCeremony).
 */
export interface CliPresenceRequestState {
  requestId: string
  status: CliPresenceRequestStatus
  userCode: string
  expiresAt: string
  permission: string
  method: string
  path: string
  bodySha256: string
}

export interface CliPresenceReadResult {
  ok: boolean
  status: number
  request?: CliPresenceRequestState
}

/**
 * Reads a lodged CLI presence-relay request's status, user code and bound action
 * (Issue #4287) — this page's only way to learn what it is about to approve. Scoped
 * server-side to the account that lodged the request; a mismatched account and an
 * unknown ID are both 404 (existence-oracle safe).
 */
export async function getCliPresenceRequest(id: string): Promise<CliPresenceReadResult> {
  const response = await apiFetch(`/api/v1/cli-presence/${encodeURIComponent(id)}`)
  if (!response.ok) {
    return { ok: false, status: response.status }
  }
  let request: CliPresenceRequestState | undefined
  try {
    const body = (await response.json()) as Record<string, unknown>
    const data = body.data as Record<string, unknown> | undefined
    if (data !== undefined && data !== null) {
      request = {
        requestId: typeof data.request_id === 'string' ? data.request_id : '',
        status: (typeof data.status === 'string' ? data.status : 'pending') as CliPresenceRequestStatus,
        userCode: typeof data.user_code === 'string' ? data.user_code : '',
        expiresAt: typeof data.expires_at === 'string' ? data.expires_at : '',
        permission: typeof data.permission === 'string' ? data.permission : '',
        method: typeof data.method === 'string' ? data.method : '',
        path: typeof data.path === 'string' ? data.path : '',
        bodySha256: typeof data.body_sha256 === 'string' ? data.body_sha256 : '',
      }
    }
  } catch {
    // Body parse is best-effort; the caller treats a missing request as an error.
  }
  return { ok: true, status: response.status, request }
}

// ── Credential requests (Issue #3723 / Epic #3711) ──────────────────────────────

/**
 * A pending credential request as read from GET /api/v1/credential-requests
 * (PendingCredentialRequestInfo, Issue #3717). Every field besides id/status/
 * fingerprints is caller-supplied at lodge time and is display-only untrusted
 * text — never used for any authorization decision here or on the server.
 */
export interface CredentialRequestEntry {
  id: string
  tenantId: string
  status: string
  publicKeyFingerprint: string
  publicKeyFingerprintShort: string
  sourceIp: string
  hostname: string
  label: string
  platform: string
  purpose: string
  createdAt: string
  expiresAt: string
}

function strField(v: unknown): string {
  return typeof v === 'string' ? v : ''
}

/** Exported for unit coverage of the shape guard; callers should use listCredentialRequests. */
export function parseCredentialRequestEntry(value: unknown): CredentialRequestEntry | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const id = strField(r.id)
  if (!id) return null
  return {
    id,
    tenantId: strField(r.tenant_id),
    status: strField(r.status),
    publicKeyFingerprint: strField(r.public_key_fingerprint),
    publicKeyFingerprintShort: strField(r.public_key_fingerprint_short),
    sourceIp: strField(r.source_ip),
    hostname: strField(r.hostname),
    label: strField(r.label),
    platform: strField(r.platform),
    purpose: strField(r.purpose),
    createdAt: strField(r.created_at),
    expiresAt: strField(r.expires_at),
  }
}

export interface ListCredentialRequestsResult {
  ok: boolean
  status: number
  requests: CredentialRequestEntry[]
}

/**
 * Lists pending credential requests (GET /api/v1/credential-requests,
 * Issue #3717). Unlike the older steward registration queue, the response is
 * the standard {data: [...]} envelope (writeSuccessResponse), not a bare array.
 */
export async function listCredentialRequests(): Promise<ListCredentialRequestsResult> {
  const response = await apiFetch('/api/v1/credential-requests')
  if (!response.ok) {
    return { ok: false, status: response.status, requests: [] }
  }
  let requests: CredentialRequestEntry[] = []
  try {
    const body = (await response.json()) as Record<string, unknown>
    if (Array.isArray(body.data)) {
      requests = body.data
        .map(parseCredentialRequestEntry)
        .filter((e): e is CredentialRequestEntry => e !== null)
    }
  } catch {
    // Body parse is best-effort; an unparseable body yields an empty list rather
    // than a thrown error, matching the ok:true/empty-list shape callers expect.
  }
  return { ok: true, status: response.status, requests }
}

/**
 * Approve request parameters (POST .../credential-requests/{id}/approve,
 * Issue #3718). fingerprint must always be the value the panel rendered for
 * this row, never operator-retyped — the server rejects a mismatch (or a
 * request that is no longer pending) with 409 rather than approving by
 * accident (Issue #3723 [REQUIRED TEST]).
 *
 * Deliberately has NO field for the root-scope marker. The epic's amendment to
 * Issue #3723 requires this screen never offer that grant, and the server's own
 * gate (principalHasCertifiedRootScope, handlers_credential_requests_approve.go)
 * can never pass for a cookie-authenticated caller — there is no parameter here
 * for any panel code path to smuggle one through even by mistake.
 */
export interface ApproveCredentialRequestParams {
  id: string
  fingerprint: string
  newAccountUsername: string
  grantAdminMarker: boolean
  grantPayloadSigningMarker: boolean
  grantRootScopeMarker: boolean
}

export interface ApproveCredentialRequestResult {
  ok: boolean
  status: number
  /** True on a 409 — the request changed after the row was rendered. */
  conflict: boolean
  errorCode?: string
  accountId?: string
  grantedMarkers?: string[]
}

export async function approveCredentialRequest(
  params: ApproveCredentialRequestParams,
): Promise<ApproveCredentialRequestResult> {
  const response = await apiFetch(
    `/api/v1/credential-requests/${encodeURIComponent(params.id)}/approve`,
    {
      method: 'POST',
      headers: new Headers({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        fingerprint: params.fingerprint,
        new_account_username: params.newAccountUsername,
        grant_admin_marker: params.grantAdminMarker,
        grant_payload_signing_marker: params.grantPayloadSigningMarker,
        grant_root_scope_marker: params.grantRootScopeMarker,
      }),
    },
  )
  if (!response.ok) {
    let errorCode: string | undefined
    try {
      const body = (await response.json()) as Record<string, unknown>
      const error = body.error as Record<string, unknown> | undefined
      if (error !== undefined && typeof error.code === 'string') errorCode = error.code
    } catch {
      // Body parse is best-effort.
    }
    return { ok: false, status: response.status, conflict: response.status === 409, errorCode }
  }
  let accountId: string | undefined
  let grantedMarkers: string[] | undefined
  try {
    const body = (await response.json()) as Record<string, unknown>
    const data = body.data as Record<string, unknown> | undefined
    if (data !== undefined && data !== null) {
      if (typeof data.account_id === 'string') accountId = data.account_id
      if (Array.isArray(data.granted_markers)) {
        grantedMarkers = data.granted_markers.filter((m): m is string => typeof m === 'string')
      }
    }
  } catch {
    // Body parse is best-effort.
  }
  return { ok: true, status: response.status, conflict: false, accountId, grantedMarkers }
}

export interface DenyCredentialRequestResult {
  ok: boolean
  status: number
}

/** POST .../credential-requests/{id}/deny (Issue #3717). No body — deny carries no reason field here. */
export async function denyCredentialRequest(id: string): Promise<DenyCredentialRequestResult> {
  const response = await apiFetch(`/api/v1/credential-requests/${encodeURIComponent(id)}/deny`, {
    method: 'POST',
  })
  return { ok: response.ok, status: response.status }
}

/**
 * Server-side logout (CSRF-checked). A 401 means the session was already
 * gone — the caller returns to the signin state either way, so it is not
 * routed through the session-expired listener.
 *
 * Resolves false only when the controller refused the request because it is
 * pausing changes: nothing was carried out, the session and its cookies are as
 * they were, and the logout has to be sent again.
 */
export async function logoutRequest(): Promise<boolean> {
  const headers = new Headers()
  const cookieValue = readCookie(csrfCookieSession)
  if (cookieValue !== null) {
    headers.set(csrfHeader, cookieValue)
  }
  const response = await fetch('/api/v1/web/logout', {
    method: 'POST',
    headers,
    credentials: 'same-origin',
  })
  return !(await changesPaused(response))
}
