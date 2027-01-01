// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Account fetch hooks (Issue #2733, #3133, #2974, #3134, #3132, #3574).
 *
 * Endpoints covered:
 *   GET    /api/v1/accounts                                → useWebAccountList
 *   GET    /api/v1/accounts/{u}                           → getWebAccount (adds allow_software_authenticator, which the list omits)
 *   POST   /api/v1/accounts                               → createWebAccount (step-up gated; mints enrollment link, or approves an agent enrollment_request key)
 *   PUT    /api/v1/accounts/{u}                           → updateWebAccount (Issue #3132; permissions/disabled/reset_credentials;
 *                                                            reset_credentials + enrollment_request re-keys an agent account, no link)
 *   POST   /api/v1/accounts/{u}/enrollment-link/revoke    → revokeEnrollmentLink
 *   POST   /api/v1/accounts/{u}/enrollment-key/revoke     → revokeEnrollmentKey (withdraws an approved, unregistered agent key)
 *   PUT    /api/v1/accounts/{u}/software-authenticator    → setSoftwareAuthenticatorFlag (presence tap; enabling needs root scope)
 *   GET    /api/v1/rbac/roles                                  → useRoleList
 *   GET    /api/v1/rbac/permissions                           → usePermissionList
 *   POST   /api/v1/rbac/roles                                 → createRole
 *   PUT    /api/v1/rbac/roles/{id}                            → updateRole
 *   DELETE /api/v1/rbac/roles/{id}                            → deleteRole
 *   GET    /api/v1/rbac/subjects/{id}/roles                   → useSubjectRoles (Issue #3134)
 *   POST   /api/v1/rbac/subjects/{id}/roles                   → assignSubjectRole (Issue #3134)
 *   DELETE /api/v1/rbac/subjects/{id}/roles/{role_id}         → revokeSubjectRole (Issue #3134)
 *
 * Security A9.1: username/role name/description values originate from
 * user-supplied content. All string fields are coerced via str(). Callers
 * must render them as text nodes only, never via dangerouslySetInnerHTML.
 *
 * M-AUTH-2: role create/update/delete and subject role grant/revoke are
 * sensitive operations. Each carries an operator justification in the
 * X-Justification header — the controller rejects the operation and records an
 * audit failure without one.
 *
 * Step-up (Issue #2974, ADR-021 Decision 6): account-create is gated at
 * AssuranceStrong. The apiFetch interceptor handles the 401 + CFGMS-StepUp
 * response transparently via the StepUpModal — callers do not need extra
 * step-up logic. No password is ever sent or stored.
 *
 * Response shape: list endpoints return the standard { data: [...] }
 * envelope, matching writeSuccessResponse in the server.
 */
import { useCallback, useEffect, useState } from 'react'
import { apiFetch } from '../api/client.ts'
import { isBlankEnrollmentRequest } from './enrollmentRequest.ts'

// ── Primitive coercers ────────────────────────────────────────────────────────

function str(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function strArr(value: unknown): string[] {
  if (!Array.isArray(value)) return []
  return value.filter((v): v is string => typeof v === 'string')
}

// ── Types ─────────────────────────────────────────────────────────────────────

export interface WebAccountInfo {
  id: string
  username: string
  tenant_id: string
  /** True for a root-scope account (no tenant restriction). Absent when false. */
  root_scope?: boolean
  permissions: string[]
  disabled: boolean // Issue #3132
  created_at: string
  has_outstanding_enrollment_link: boolean // Issue #2974
  /** Role names (Issue #4602). Undefined when the caller may not read subject roles. */
  roles?: string[]
  /** Approved agent public key not yet registered (ADR-021 Amendment 14). Absent when none is pending. */
  enrollment_key?: EnrollmentKeyInfo
  /**
   * The software-authenticator flag. Only the single-account read carries it; undefined
   * when the response does not say (the list does not).
   */
  allow_software_authenticator?: boolean
}

/** An administrator-approved authenticator public key; public data only. */
export interface EnrollmentKeyInfo {
  fingerprint: string
  credential_id: string
  approved_at: string
  expires_at: string
}

/**
 * Result of creating a new web account (POST /api/v1/accounts).
 * The enrollment_magic_link is the raw token shown ONCE to the admin for
 * out-of-band handoff. It is never returned in subsequent list or get responses.
 * No password is ever set — accounts are passkey-only (ADR-021 Amendment 1).
 */
export interface WebAccountCreateResult {
  account: WebAccountInfo
  /** Raw enrollment token (>=128-bit random, hex-encoded). Shown once. */
  enrollment_magic_link: string
}

export interface RoleInfo {
  id: string
  name: string
  description: string
  permissions: string[]
  tenant_id: string
  /** The query set of the role (Issue #6542). Absent when the answer names none. */
  query_set_id?: string
  /** Questions one holder may ask in a minute. Absent when the answer names none. */
  query_limit?: number
  created_at: string
  updated_at: string
}

export interface PermissionInfo {
  id: string
  name: string
  description: string
  resource_type: string
  actions: string[]
}

// ── Parse helpers ─────────────────────────────────────────────────────────────

function parseEnrollmentKey(value: unknown): EnrollmentKeyInfo | undefined {
  if (typeof value !== 'object' || value === null) return undefined
  const r = value as Record<string, unknown>
  const fingerprint = str(r.fingerprint)
  if (!fingerprint) return undefined
  return {
    fingerprint,
    credential_id: str(r.credential_id),
    approved_at: str(r.approved_at),
    expires_at: str(r.expires_at),
  }
}

export function parseWebAccountInfo(value: unknown): WebAccountInfo | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const id = str(r.id)
  if (!id) return null
  const enrollmentKey = parseEnrollmentKey(r.enrollment_key)
  return {
    id,
    username: str(r.username),
    tenant_id: str(r.tenant_id),
    ...(r.root_scope === true ? { root_scope: true } : {}),
    permissions: strArr(r.permissions),
    disabled: r.disabled === true,
    created_at: str(r.created_at),
    has_outstanding_enrollment_link: r.has_outstanding_enrollment_link === true,
    ...(Array.isArray(r.roles) ? { roles: strArr(r.roles) } : {}),
    ...(enrollmentKey ? { enrollment_key: enrollmentKey } : {}),
    ...(typeof r.allow_software_authenticator === 'boolean'
      ? { allow_software_authenticator: r.allow_software_authenticator }
      : {}),
  }
}

/**
 * Parse a WebAccountCreateResult from POST /api/v1/accounts response data.
 * The enrollment_magic_link is safe to display (hex-encoded, no injection risk).
 */
export function parseWebAccountCreateResult(data: unknown): WebAccountCreateResult | null {
  if (typeof data !== 'object' || data === null) return null
  const r = data as Record<string, unknown>
  const account = parseWebAccountInfo(data)
  if (account === null) return null
  return {
    account,
    enrollment_magic_link: str(r.enrollment_magic_link),
  }
}

export function parseWebAccountList(data: unknown): WebAccountInfo[] {
  if (!Array.isArray(data)) throw new Error('unexpected response shape')
  const list: WebAccountInfo[] = []
  for (const item of data) {
    const a = parseWebAccountInfo(item)
    if (a !== null) list.push(a)
  }
  return list
}

export function parseRoleInfo(value: unknown): RoleInfo | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const id = str(r.id)
  if (!id) return null
  return {
    id,
    name: str(r.name),
    description: str(r.description),
    permissions: strArr(r.permissions),
    tenant_id: str(r.tenant_id),
    ...(str(r.query_set_id) !== '' ? { query_set_id: str(r.query_set_id) } : {}),
    ...(typeof r.query_limit === 'number' && r.query_limit > 0 ? { query_limit: r.query_limit } : {}),
    created_at: str(r.created_at),
    updated_at: str(r.updated_at),
  }
}

export function parseRoleList(data: unknown): RoleInfo[] {
  if (!Array.isArray(data)) throw new Error('unexpected response shape')
  const list: RoleInfo[] = []
  for (const item of data) {
    const r = parseRoleInfo(item)
    if (r !== null) list.push(r)
  }
  return list
}

export function parsePermissionInfo(value: unknown): PermissionInfo | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const id = str(r.id)
  if (!id) return null
  return {
    id,
    name: str(r.name),
    description: str(r.description),
    resource_type: str(r.resource_type),
    actions: strArr(r.actions),
  }
}

export function parsePermissionList(data: unknown): PermissionInfo[] {
  if (!Array.isArray(data)) throw new Error('unexpected response shape')
  const list: PermissionInfo[] = []
  for (const item of data) {
    const p = parsePermissionInfo(item)
    if (p !== null) list.push(p)
  }
  return list
}

// ── Generic fetch outcome ─────────────────────────────────────────────────────

interface FetchOutcome<T> {
  key: string
  data?: T
  error?: string
  fetchedAtMs: number
}

// ── useWebAccountList ─────────────────────────────────────────────────────────

export interface UseWebAccountListResult {
  accounts: WebAccountInfo[]
  loading: boolean
  error: string | null
  retry: () => void
}

export function useWebAccountList(): UseWebAccountListResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome<WebAccountInfo[]> | null>(null)
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const key = `accounts:${attempt}`

  useEffect(() => {
    let cancelled = false
    apiFetch('/api/v1/accounts')
      .then(async (response) => {
        if (!response.ok)
          throw new Error(`GET /api/v1/accounts — ${response.status}`)
        const body: unknown = await response.json()
        const parsed = parseWebAccountList(
          (body as Record<string, unknown> | null)?.data,
        )
        if (cancelled) return
        setOutcome({ key, data: parsed, fetchedAtMs: Date.now() })
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setOutcome({
          key,
          error:
            cause instanceof Error && cause.message
              ? cause.message
              : 'GET /api/v1/accounts — request failed',
          fetchedAtMs: Date.now(),
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, attempt])

  const current = outcome?.key === key ? outcome : null
  return {
    accounts: current?.data ?? [],
    loading: current === null,
    error: current?.error ?? null,
    retry,
  }
}

// ── useRoleList ───────────────────────────────────────────────────────────────

export interface UseRoleListResult {
  roles: RoleInfo[]
  loading: boolean
  error: string | null
  retry: () => void
}

export function useRoleList(): UseRoleListResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome<RoleInfo[]> | null>(null)
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const key = `roles:${attempt}`

  useEffect(() => {
    let cancelled = false
    apiFetch('/api/v1/rbac/roles')
      .then(async (response) => {
        if (!response.ok)
          throw new Error(`GET /api/v1/rbac/roles — ${response.status}`)
        const body: unknown = await response.json()
        const parsed = parseRoleList(
          (body as Record<string, unknown> | null)?.data,
        )
        if (cancelled) return
        setOutcome({ key, data: parsed, fetchedAtMs: Date.now() })
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setOutcome({
          key,
          error:
            cause instanceof Error && cause.message
              ? cause.message
              : 'GET /api/v1/rbac/roles — request failed',
          fetchedAtMs: Date.now(),
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, attempt])

  const current = outcome?.key === key ? outcome : null
  return {
    roles: current?.data ?? [],
    loading: current === null,
    error: current?.error ?? null,
    retry,
  }
}

// ── usePermissionList ─────────────────────────────────────────────────────────

export interface UsePermissionListResult {
  permissions: PermissionInfo[]
  loading: boolean
  error: string | null
}

export function usePermissionList(): UsePermissionListResult {
  const [outcome, setOutcome] = useState<FetchOutcome<PermissionInfo[]> | null>(null)
  const key = 'permissions:0'

  useEffect(() => {
    let cancelled = false
    apiFetch('/api/v1/rbac/permissions')
      .then(async (response) => {
        if (!response.ok)
          throw new Error(`GET /api/v1/rbac/permissions — ${response.status}`)
        const body: unknown = await response.json()
        const parsed = parsePermissionList(
          (body as Record<string, unknown> | null)?.data,
        )
        if (cancelled) return
        setOutcome({ key, data: parsed, fetchedAtMs: Date.now() })
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setOutcome({
          key,
          error:
            cause instanceof Error && cause.message
              ? cause.message
              : 'GET /api/v1/rbac/permissions — request failed',
          fetchedAtMs: Date.now(),
        })
      })
    return () => {
      cancelled = true
    }
  }, [key])

  const current = outcome?.key === key ? outcome : null
  return {
    permissions: current?.data ?? [],
    loading: current === null,
    error: current?.error ?? null,
  }
}

// ── Web account mutations (Issue #2974) ──────────────────────────────────────

/**
 * AccountRequestError is a refusal by an account route. It keeps the controller's
 * HTTP status and error code next to the message so a caller can act on a specific
 * refusal (for example ENROLLMENT_REQUEST_REQUIRED) instead of matching text.
 */
export class AccountRequestError extends Error {
  readonly status: number
  readonly code: string
  /**
   * error.details.publications_revoked of a failed account delete asked to revoke what the
   * person set up: whether the person's workflow publications were revoked before the
   * failure. Undefined when the answer does not say.
   */
  readonly publicationsRevoked?: boolean
  constructor(message: string, status: number, code: string, publicationsRevoked?: boolean) {
    super(message)
    this.name = 'AccountRequestError'
    this.status = status
    this.code = code
    if (publicationsRevoked !== undefined) this.publicationsRevoked = publicationsRevoked
  }
}

/** Reads the controller's { error: { message, code } } envelope off a failed response. */
async function accountRequestError(
  response: Response,
  fallback: string,
  byCode: Record<string, string> = {},
): Promise<AccountRequestError> {
  const errBody = (await response.json().catch(() => ({}))) as Record<string, unknown>
  const err = errBody?.error
  const envelope = typeof err === 'object' && err !== null ? (err as Record<string, unknown>) : {}
  const code = typeof envelope.code === 'string' ? envelope.code : ''
  const message = typeof envelope.message === 'string' ? envelope.message : ''
  const details =
    typeof envelope.details === 'object' && envelope.details !== null
      ? (envelope.details as Record<string, unknown>)
      : {}
  return new AccountRequestError(
    message || Object.entries(byCode).find(([k]) => k === code)?.[1] || `${fallback} — ${response.status}`,
    response.status,
    code,
    typeof details.publications_revoked === 'boolean' ? details.publications_revoked : undefined,
  )
}

/**
 * What to say when the controller refuses an enrollment request for its tenant or its
 * version and sends no message of its own (the server's message wins when it has one).
 */
export const ENROLLMENT_REQUEST_SCOPE_MESSAGES: Record<string, string> = {
  ENROLLMENT_REQUEST_WRONG_TENANT:
    'The enrollment request was made for a different tenant than the account. Make a request for the right tenant on the agent host.',
  ENROLLMENT_REQUEST_VERSION:
    'The enrollment request was made by an older cfg. Make a new request with a current cfg on the agent host.',
  ENROLLMENT_REQUEST_SCOPE_CHANGE:
    'A key cannot be approved in the same change that moves the account to another tenant or scope. Keep the account where it is, or move it first.',
}

/**
 * AccountCreateUncertainError is thrown when the controller accepted an account
 * create (2xx) but the response cannot be used as asked: the account may exist
 * now, so the caller must refresh the account list and tell the operator to check
 * it rather than report that nothing happened.
 */
export class AccountCreateUncertainError extends Error {
  constructor(detail: string) {
    super(`The account may have been created, but the result cannot be confirmed: ${detail} Check the account list before trying again.`)
    this.name = 'AccountCreateUncertainError'
  }
}

/** Why a re-key that the controller accepted (2xx) could not be confirmed. */
export type AccountUpdateUncertainReason = 'link-issued' | 'no-key' | 'unexpected-shape' | 'unreadable'

function uncertainRekeyMessage(reason: AccountUpdateUncertainReason): string {
  switch (reason) {
    case 'link-issued':
      return (
        'The controller reset the account but did not approve the key in the enrollment request: an enrollment link ' +
        'was issued instead. The link was not shown, and it stays valid until it is revoked. Revoke the enrollment ' +
        'link for this account now, then check the account before re-keying it again.'
      )
    case 'no-key':
      return (
        'The account may have been re-keyed, but the controller did not report the approved key for the enrollment ' +
        'request. Check the account in the list before re-keying it again.'
      )
    case 'unexpected-shape':
      return (
        'The account may have been re-keyed, but the controller response had an unexpected shape. Check the account ' +
        'in the list before re-keying it again.'
      )
    case 'unreadable':
      return (
        'The account may have been re-keyed, but the controller response could not be read. Check the account in ' +
        'the list before re-keying it again.'
      )
  }
}

/**
 * AccountUpdateUncertainError is thrown when the controller accepted an account
 * re-key (2xx) but the response cannot be used as asked: the account may have been
 * changed, so the caller must refresh the account list and tell the operator to check
 * it. reason says what went wrong; 'link-issued' means an enrollment link now exists
 * for the account and must be revoked.
 */
export class AccountUpdateUncertainError extends Error {
  readonly reason: AccountUpdateUncertainReason
  constructor(reason: AccountUpdateUncertainReason) {
    super(uncertainRekeyMessage(reason))
    this.name = 'AccountUpdateUncertainError'
    this.reason = reason
  }
}

/**
 * Create a new web-admin account (step-up gated via apiFetch interceptor).
 *
 * No password is ever sent — accounts are passkey-only (ADR-021 Amendment 1).
 * The response includes a single-use enrollment_magic_link shown exactly once.
 * The apiFetch interceptor handles the 401 + CFGMS-StepUp challenge transparently
 * via the StepUpModal, so callers do not need to handle step-up explicitly.
 */
export async function createWebAccount(
  username: string,
  tenantId?: string,
  permissions?: string[],
  enrollmentRequest?: string,
  rootScope?: boolean,
): Promise<WebAccountCreateResult> {
  const body: Record<string, unknown> = { username }
  // Blank by the controller's own white-space rule; anything else is sent exactly
  // as given, so the controller verifies the same text the browser parsed.
  const hasRequest = enrollmentRequest !== undefined && !isBlankEnrollmentRequest(enrollmentRequest)
  if (hasRequest) body.enrollment_request = enrollmentRequest
  if (tenantId && tenantId.trim()) body.tenant_id = tenantId.trim()
  if (rootScope) body.root_scope = true
  if (permissions && permissions.length > 0) body.permissions = permissions

  const response = await apiFetch('/api/v1/accounts', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!response.ok) {
    throw await accountRequestError(response, 'Create failed', ENROLLMENT_REQUEST_SCOPE_MESSAGES)
  }
  // From here on the controller has answered 2xx: the account exists (or was
  // updated) whatever goes wrong next, so every failure is AccountCreateUncertainError.
  let respBody: Record<string, unknown>
  try {
    respBody = (await response.json()) as Record<string, unknown>
  } catch {
    throw new AccountCreateUncertainError('The controller response could not be read.')
  }
  const result = parseWebAccountCreateResult(respBody?.data ?? respBody)
  if (result === null) {
    throw new AccountCreateUncertainError('The controller response had an unexpected shape.')
  }
  // An approved key mints no enrollment link. A link in this response means the
  // controller did something other than what was asked: never show it.
  if (hasRequest && result.enrollment_magic_link) {
    throw new AccountCreateUncertainError(
      'The controller returned an enrollment link for an agent enrollment request; the link was discarded.',
    )
  }
  if (hasRequest && !result.account.enrollment_key) {
    throw new AccountCreateUncertainError('The controller did not report the approved key for the enrollment request.')
  }
  return result
}

/**
 * Revoke an outstanding (unredeemed) enrollment magic link for an account.
 * Requires AssuranceStrong — step-up is handled by apiFetch interceptor.
 */
export async function revokeEnrollmentLink(username: string): Promise<void> {
  const response = await apiFetch(
    `/api/v1/accounts/${encodeURIComponent(username)}/enrollment-link/revoke`,
    { method: 'POST' },
  )
  if (!response.ok) {
    const errBody = (await response.json().catch(() => ({}))) as Record<string, unknown>
    const errMsg =
      (errBody?.error as Record<string, unknown>)?.message as string ||
      `Revoke failed — ${response.status}`
    throw new Error(errMsg)
  }
}

/**
 * Withdraw an approved, not yet registered agent key
 * (POST /api/v1/accounts/{username}/enrollment-key/revoke). Same permission and
 * assurance as revokeEnrollmentLink: Strong, no presence tap. The controller answers
 * 409 NO_PENDING_ENROLLMENT_KEY when no key is pending (already registered or revoked).
 */
export async function revokeEnrollmentKey(username: string): Promise<void> {
  const response = await apiFetch(
    `/api/v1/accounts/${encodeURIComponent(username)}/enrollment-key/revoke`,
    { method: 'POST' },
  )
  if (!response.ok) {
    throw await accountRequestError(response, 'Revoke failed', {
      NO_PENDING_ENROLLMENT_KEY:
        'There is no approved enrollment key to revoke: it was already registered or revoked.',
      ACCOUNT_NOT_FOUND: 'The account was not found.',
    })
  }
}

/** Read one account (GET /api/v1/accounts/{username}); the only read that carries the software-authenticator flag. */
export async function getWebAccount(username: string): Promise<WebAccountInfo> {
  const response = await apiFetch(`/api/v1/accounts/${encodeURIComponent(username)}`)
  if (!response.ok) throw await accountRequestError(response, 'Read failed')
  const body = (await response.json()) as Record<string, unknown>
  const account = parseWebAccountInfo(body?.data ?? body)
  if (account === null) throw new Error('Unexpected response shape from account read')
  return account
}

/**
 * Set or clear the software-authenticator flag
 * (PUT /api/v1/accounts/{username}/software-authenticator). The route needs a presence
 * tap (the apiFetch interceptor runs it) and enabling needs a root-scope caller; the
 * controller decides and its refusal (ROOT_SCOPE_REQUIRED, SOFTWARE_AUTHENTICATOR_NOT_ALLOWED,
 * SOFTWARE_AUTHENTICATOR_POLICY_UNAVAILABLE, ...) is thrown as an AccountRequestError.
 * Resolves the flag the controller now holds.
 */
export async function setSoftwareAuthenticatorFlag(username: string, enabled: boolean): Promise<boolean> {
  const response = await apiFetch(
    `/api/v1/accounts/${encodeURIComponent(username)}/software-authenticator`,
    {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    },
  )
  if (!response.ok) {
    throw await accountRequestError(response, 'Software authenticator change failed', {
      ROOT_SCOPE_REQUIRED: 'Only a root-scope administrator may enable a software authenticator.',
      SOFTWARE_AUTHENTICATOR_NOT_ALLOWED: 'A software authenticator cannot be allowed for this account.',
      SOFTWARE_AUTHENTICATOR_POLICY_UNAVAILABLE: 'Software authenticator policy cannot be evaluated right now.',
    })
  }
  const body = (await response.json().catch(() => ({}))) as Record<string, unknown>
  const data = (body?.data ?? body) as Record<string, unknown>
  return data?.allow_software_authenticator === true
}

// ── Web account update (Issue #3132) ─────────────────────────────────────────

export interface WebAccountUpdateOptions {
  permissions?: string[]
  disabled?: boolean
  resetCredentials?: boolean
  /**
   * An agent enrollment request, sent only together with resetCredentials: the account
   * is re-keyed (passkeys removed, sessions ended, the request's key approved, no link
   * minted, the software-authenticator flag turned off if it was on). A blank request
   * is refused before any request is sent.
   */
  enrollmentRequest?: string
  /**
   * Also revoke the schedules and triggers the account owns and the workflow versions it
   * published. Sent as revoke_set_up only when true; without it the person's triggers keep
   * running under them and the versions they published keep verifying.
   */
  revokeSetUp?: boolean
}

export interface WebAccountUpdateResult {
  /** The revocation outcome, present only when revokeSetUp was asked for. */
  setUpRevocation?: SetUpRevocation
  account: WebAccountInfo
  /** Present only when reset_credentials was true without a request and a new link was minted. */
  enrollmentMagicLink?: string
}

/**
 * Update a web-admin account (PUT /api/v1/accounts/{username}).
 *
 * All options are optional — omitted fields retain their current server-side
 * values. Set resetCredentials to true to revoke all passkeys and mint a fresh
 * enrollment magic link (returned as enrollmentMagicLink in the result when
 * the server issues one — show it exactly once, same as the create flow).
 *
 * With resetCredentials and enrollmentRequest the account is re-keyed instead: no link
 * is minted and the result's account.enrollment_key carries the approved fingerprint.
 * A link in that answer, no key, or an unusable answer throws AccountUpdateUncertainError.
 * A blank enrollmentRequest throws before anything is sent: without it the same PUT is a
 * passkey reset that mints a link.
 */
export async function updateWebAccount(
  username: string,
  options: WebAccountUpdateOptions,
): Promise<WebAccountUpdateResult> {
  // Blank by the controller's own white-space rule. A caller that passes a request means
  // a re-key; dropping a blank one would turn the PUT into a link-minting reset.
  if (options.enrollmentRequest !== undefined && isBlankEnrollmentRequest(options.enrollmentRequest)) {
    throw new Error('The enrollment request is empty: paste or load the agent enrollment request.')
  }
  const body: Record<string, unknown> = {}
  if (options.permissions !== undefined) body.permissions = options.permissions
  if (options.disabled !== undefined) body.disabled = options.disabled
  if (options.resetCredentials) body.reset_credentials = true
  if (options.revokeSetUp === true) body.revoke_set_up = true
  // Sent exactly as given, so the controller verifies the same text the browser parsed.
  const hasRequest = options.resetCredentials === true && options.enrollmentRequest !== undefined
  if (hasRequest) body.enrollment_request = options.enrollmentRequest

  const response = await apiFetch(
    `/api/v1/accounts/${encodeURIComponent(username)}`,
    {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    },
  )
  if (!response.ok) {
    throw await accountRequestError(response, 'Update failed', {
      PERMISSION_ESCALATION: 'This change involves a permission you do not have, so it was refused.',
      ...ENROLLMENT_REQUEST_SCOPE_MESSAGES,
      ENROLLMENT_REQUEST_CURRENT_CREDENTIAL:
        'The enrollment request names the credential being reset. Create a new authenticator on the agent host and ' +
        'use the enrollment request it emits.',
    })
  }
  // From here on the controller has answered 2xx: the change happened whatever goes
  // wrong next, so a re-key with an unusable answer is AccountUpdateUncertainError.
  let respBody: Record<string, unknown>
  try {
    respBody = (await response.json()) as Record<string, unknown>
  } catch (cause: unknown) {
    if (hasRequest) throw new AccountUpdateUncertainError('unreadable')
    throw cause
  }
  const data = (respBody?.data ?? respBody) as Record<string, unknown>
  const account = parseWebAccountInfo(data)
  if (account === null) {
    if (hasRequest) throw new AccountUpdateUncertainError('unexpected-shape')
    throw new Error('Unexpected response shape from account update')
  }
  const enrollmentMagicLink =
    typeof data.enrollment_magic_link === 'string' && data.enrollment_magic_link
      ? data.enrollment_magic_link
      : undefined
  // An approved key mints no enrollment link. A link in this response means the
  // controller did something other than what was asked: never show it.
  if (hasRequest && enrollmentMagicLink) throw new AccountUpdateUncertainError('link-issued')
  if (hasRequest && !account.enrollment_key) throw new AccountUpdateUncertainError('no-key')
  return {
    account,
    enrollmentMagicLink,
    ...(options.revokeSetUp === true ? { setUpRevocation: parseSetUpRevocation(data) } : {}),
  }
}

// ── What an account set up (Issue #6490) ─────────────────────────────────────

/** One trigger or schedule an account owns (GET /api/v1/accounts/{username}/set-up). */
export interface SetUpItem {
  id: string
  name: string
  type: string
  tenantId: string
  status: string
  stoppedReason: string
}

/** The revoke-set-up part of an answer: what was revoked, what failed, and whether to retry. */
export interface SetUpRevocation {
  revoked: string[]
  failed: string[]
  /**
   * publications_revoked: true when the controller revoked the workflow versions the person
   * published, false when it says it could not, undefined when the answer did not say (the
   * revocation is then incomplete).
   */
  publicationsRevoked?: boolean
  incomplete: boolean
  /** The answer did not carry revoked_set_up: the revocation is not confirmed. */
  unconfirmed?: boolean
}

function idList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []
}

/**
 * Reads revoked_set_up, revoke_failed, publications_revoked and revoke_incomplete off an
 * answer's data.
 */
export function parseSetUpRevocation(data: unknown): SetUpRevocation {
  const d = typeof data === 'object' && data !== null ? (data as Record<string, unknown>) : {}
  // Asked for, so the controller always answers revoked_set_up (an empty list when none).
  // Anything else is an old controller or an unreadable answer: not a false "Revoked 0".
  if (!Array.isArray(d.revoked_set_up)) return { revoked: [], failed: [], incomplete: true, unconfirmed: true }
  // A controller that does not say whether it revoked the person's workflow publications
  // (one that predates it) is not taken to have revoked them: the revocation is incomplete.
  const saysPublications = typeof d.publications_revoked === 'boolean'
  return {
    revoked: idList(d.revoked_set_up),
    failed: idList(d.revoke_failed),
    ...(saysPublications ? { publicationsRevoked: d.publications_revoked as boolean } : {}),
    incomplete: d.revoke_incomplete === true || !saysPublications,
  }
}

export function parseSetUpList(data: unknown): SetUpItem[] {
  const d = typeof data === 'object' && data !== null ? (data as Record<string, unknown>) : {}
  if (!Array.isArray(d.set_up)) return []
  const items: SetUpItem[] = []
  for (const v of d.set_up) {
    if (typeof v !== 'object' || v === null) continue
    const r = v as Record<string, unknown>
    if (typeof r.id !== 'string' || r.id === '') continue
    const text = (x: unknown) => (typeof x === 'string' ? x : '')
    items.push({
      id: r.id,
      name: text(r.name),
      type: text(r.type),
      tenantId: text(r.tenant_id),
      status: text(r.status),
      stoppedReason: text(r.stopped_reason),
    })
  }
  return items
}

/** GET /api/v1/accounts/{username}/set-up: what a revoke would stop (account:get). */
export async function getAccountSetUp(username: string): Promise<SetUpItem[]> {
  const response = await apiFetch(`/api/v1/accounts/${encodeURIComponent(username)}/set-up`)
  if (!response.ok) throw await accountRequestError(response, 'Could not load what this person set up')
  const body = (await response.json().catch(() => ({}))) as Record<string, unknown>
  return parseSetUpList(body?.data ?? body)
}

/** POST /api/v1/accounts/{username}/revoke-set-up: the standalone revoke (account:update). */
export async function revokeAccountSetUp(username: string): Promise<SetUpRevocation> {
  const response = await apiFetch(
    `/api/v1/accounts/${encodeURIComponent(username)}/revoke-set-up`,
    { method: 'POST' },
  )
  if (!response.ok) throw await accountRequestError(response, 'Revoke failed')
  const body = (await response.json().catch(() => ({}))) as Record<string, unknown>
  return parseSetUpRevocation(body?.data ?? body)
}

// ── Deleted accounts (Issue #6490) ────────────────────────────────────────────

/**
 * One deleted-account record (GET /api/v1/deleted-accounts): public data only. A deleted
 * account is named by its account ID; a username can be used again by a new account.
 */
export interface DeletedAccountInfo {
  id: string
  username: string
  tenantId: string
  rootScope: boolean
  deletedAt: string
}

/** The deleted accounts in the caller's scope, and how many stored records could not be read. */
export interface DeletedAccountList {
  accounts: DeletedAccountInfo[]
  skipped: number
}

export function parseDeletedAccounts(data: unknown): DeletedAccountList {
  const d = typeof data === 'object' && data !== null ? (data as Record<string, unknown>) : {}
  const accounts: DeletedAccountInfo[] = []
  for (const v of Array.isArray(d.deleted_accounts) ? d.deleted_accounts : []) {
    if (typeof v !== 'object' || v === null) continue
    const r = v as Record<string, unknown>
    if (typeof r.id !== 'string' || r.id === '') continue
    const text = (x: unknown) => (typeof x === 'string' ? x : '')
    accounts.push({
      id: r.id,
      username: text(r.username),
      tenantId: text(r.tenant_id),
      rootScope: r.root_scope === true,
      deletedAt: text(r.deleted_at),
    })
  }
  const skipped = typeof d.skipped === 'number' && d.skipped > 0 ? d.skipped : 0
  return { accounts, skipped }
}

function deletedAccountPath(id: string, suffix: string): string {
  return `/api/v1/deleted-accounts/${encodeURIComponent(id)}${suffix}`
}

/** GET /api/v1/deleted-accounts: the deleted accounts in the caller's scope (account:list). */
export async function listDeletedAccounts(): Promise<DeletedAccountList> {
  const response = await apiFetch('/api/v1/deleted-accounts')
  if (!response.ok) throw await accountRequestError(response, 'Could not load the deleted accounts')
  const body = (await response.json().catch(() => ({}))) as Record<string, unknown>
  return parseDeletedAccounts(body?.data ?? body)
}

/** GET /api/v1/deleted-accounts/{id}/set-up: what a revoke would stop. */
export async function getDeletedAccountSetUp(id: string): Promise<SetUpItem[]> {
  const response = await apiFetch(deletedAccountPath(id, '/set-up'))
  if (!response.ok) throw await accountRequestError(response, 'Could not load what this person set up')
  const body = (await response.json().catch(() => ({}))) as Record<string, unknown>
  return parseSetUpList(body?.data ?? body)
}

/** POST /api/v1/deleted-accounts/{id}/revoke-set-up: revoke what a deleted person set up (account:update). */
export async function revokeDeletedAccountSetUp(id: string): Promise<SetUpRevocation> {
  const response = await apiFetch(deletedAccountPath(id, '/revoke-set-up'), { method: 'POST' })
  if (!response.ok) throw await accountRequestError(response, 'Revoke failed')
  const body = (await response.json().catch(() => ({}))) as Record<string, unknown>
  return parseSetUpRevocation(body?.data ?? body)
}

/**
 * DELETE /api/v1/accounts/{username}, with ?revoke_set_up=true only when asked. The
 * revocation outcome is present only when it was asked for.
 */
export async function deleteWebAccount(
  username: string,
  options: { revokeSetUp?: boolean } = {},
): Promise<SetUpRevocation | undefined> {
  const query = options.revokeSetUp === true ? '?revoke_set_up=true' : ''
  const response = await apiFetch(
    `/api/v1/accounts/${encodeURIComponent(username)}${query}`,
    { method: 'DELETE' },
  )
  if (!response.ok) throw await accountRequestError(response, 'Delete failed')
  if (options.revokeSetUp !== true) return undefined
  const body = (await response.json().catch(() => ({}))) as Record<string, unknown>
  return parseSetUpRevocation(body?.data ?? body)
}

// ── Justification (M-AUTH-2) ──────────────────────────────────────────────────

/** Server floor: features/rbac/sensitive_operations.go rejects shorter values. */
export const JUSTIFICATION_MIN_LENGTH = 10
/** Server ceiling: features/rbac/sensitive_operations.go rejects longer values. */
export const JUSTIFICATION_MAX_LENGTH = 1000

/**
 * Validate an operator-supplied justification against the same bounds the
 * controller enforces, returning an operator-facing message or null when valid.
 *
 * M-AUTH-2: role create/update/delete are sensitive operations. The RBAC
 * manager rejects them before any store write unless a justification of
 * 10–1000 bytes is present, and records it on the audit event. A header value
 * is sent as one byte per character, so counting characters here gives the
 * same bounds. Checking here gives the reason without a round trip.
 *
 * The value travels as an HTTP header, so it must also be a valid header
 * value: no control characters (header injection / request splitting) and no
 * code points above U+00FF (the fetch Headers ByteString limit — a pasted
 * smart quote would otherwise throw inside apiFetch).
 */
export function validateJustification(justification: string): string | null {
  const trimmed = justification.trim()
  if (trimmed.length === 0) return 'Justification is required'
  if (trimmed.length < JUSTIFICATION_MIN_LENGTH)
    return `Justification must be at least ${JUSTIFICATION_MIN_LENGTH} characters`
  if (trimmed.length > JUSTIFICATION_MAX_LENGTH)
    return `Justification must be at most ${JUSTIFICATION_MAX_LENGTH} characters`
  if (/[^\x20-\x7E\xA0-\xFF]/.test(trimmed))
    return 'Justification must use plain text characters only'
  return null
}

/**
 * Build the request headers for a role mutation (role CRUD and subject role
 * grant/revoke), throwing when the justification is unusable so no request
 * leaves the browser without one.
 */
export function mutationHeaders(justification: string, withBody: boolean): Headers {
  const invalid = validateJustification(justification)
  if (invalid !== null) throw new Error(invalid)
  const headers = new Headers({ 'X-Justification': justification.trim() })
  if (withBody) headers.set('Content-Type', 'application/json')
  return headers
}

// ── Role mutations ────────────────────────────────────────────────────────────

/*
 * No tenant_id is sent by any role mutation. The server creates the role of a
 * tenant account that names none in the account's own tenant (handlers_rbac.go,
 * handleCreateRole).
 */
export async function createRole(
  name: string,
  description: string,
  permissionIds: string[],
  justification: string,
): Promise<void> {
  const response = await apiFetch('/api/v1/rbac/roles', {
    method: 'POST',
    headers: mutationHeaders(justification, true),
    body: JSON.stringify({ name, description, permissions: permissionIds }),
  })
  if (!response.ok) {
    const errBody = (await response.json().catch(() => ({}))) as Record<string, unknown>
    const errMsg =
      (errBody?.error as Record<string, unknown>)?.message as string ||
      `Create failed — ${response.status}`
    throw new Error(errMsg)
  }
}

/*
 * The role's tenant attribution survives the edit without the client sending it:
 * handleUpdateRole loads the stored role, refuses the write when it belongs to
 * a tenant outside the caller's scope (404), and carries the stored
 * tenant_id — plus hierarchy links and creation time — into the replacement
 * record itself.
 */
export async function updateRole(
  id: string,
  name: string,
  description: string,
  permissionIds: string[],
  justification: string,
): Promise<void> {
  const response = await apiFetch(`/api/v1/rbac/roles/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: mutationHeaders(justification, true),
    body: JSON.stringify({ name, description, permissions: permissionIds }),
  })
  if (!response.ok) {
    const errBody = (await response.json().catch(() => ({}))) as Record<string, unknown>
    const errMsg =
      (errBody?.error as Record<string, unknown>)?.message as string ||
      `Update failed — ${response.status}`
    throw new Error(errMsg)
  }
}

export async function deleteRole(id: string, justification: string): Promise<void> {
  const response = await apiFetch(`/api/v1/rbac/roles/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: mutationHeaders(justification, false),
  })
  if (!response.ok) {
    const errBody = (await response.json().catch(() => ({}))) as Record<string, unknown>
    const errMsg =
      (errBody?.error as Record<string, unknown>)?.message as string ||
      `Delete failed — ${response.status}`
    throw new Error(errMsg)
  }
}

// ── Subject role management (Issue #3134) ────────────────────────────────────

export interface UseSubjectRolesResult {
  roles: RoleInfo[]
  loading: boolean
  error: string | null
  retry: () => void
}

export function useSubjectRoles(subjectId: string): UseSubjectRolesResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome<RoleInfo[]> | null>(null)
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const key = `subject-roles:${subjectId}:${attempt}`

  useEffect(() => {
    let cancelled = false
    apiFetch(`/api/v1/rbac/subjects/${encodeURIComponent(subjectId)}/roles`)
      .then(async (response) => {
        if (!response.ok)
          throw new Error(
            `GET /api/v1/rbac/subjects/${subjectId}/roles — ${response.status}`,
          )
        const body: unknown = await response.json()
        const parsed = parseRoleList(
          (body as Record<string, unknown> | null)?.data,
        )
        if (cancelled) return
        setOutcome({ key, data: parsed, fetchedAtMs: Date.now() })
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setOutcome({
          key,
          error:
            cause instanceof Error && cause.message
              ? cause.message
              : `GET /api/v1/rbac/subjects/${subjectId}/roles — request failed`,
          fetchedAtMs: Date.now(),
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, subjectId, attempt])

  const current = outcome?.key === key ? outcome : null
  return {
    roles: current?.data ?? [],
    loading: current === null,
    error: current?.error ?? null,
    retry,
  }
}

/**
 * Thrown when POST /api/v1/rbac/subjects/{id}/roles is refused by the server's
 * escalation-prevention check, because the assignment would let the subject
 * escalate their own privileges. The UI renders this as a distinct, non-generic
 * message block so the admin understands the refusal is intentional, not a
 * generic server error.
 */
export class EscalationError extends Error {
  readonly isEscalationPrevention = true as const
  constructor(message: string) {
    super(message)
    this.name = 'EscalationError'
  }
}

/**
 * 403 codes the assign endpoint returns that are NOT escalation prevention
 * (handlers_rbac_subjects.go, handlers_rbac.go). Rendering the
 * escalation-prevention notice for these would tell the admin the grant was
 * blocked to stop a privilege escalation when in fact the request was
 * malformed (no justification) or aimed at an immutable system role.
 */
const NON_ESCALATION_FORBIDDEN_CODES = new Set(['JUSTIFICATION_REQUIRED', 'SYSTEM_ROLE_IMMUTABLE'])

function errorEnvelope(errBody: Record<string, unknown>): Record<string, unknown> {
  const err = errBody?.error
  return typeof err === 'object' && err !== null ? (err as Record<string, unknown>) : {}
}

function errorMessage(errBody: Record<string, unknown>): string {
  const message = errorEnvelope(errBody).message
  return typeof message === 'string' ? message : ''
}

function errorCode(errBody: Record<string, unknown>): string {
  const code = errorEnvelope(errBody).code
  return typeof code === 'string' ? code : ''
}

/*
 * M-AUTH-2: subject role grant and revoke are sensitive operations. Manager.AssignRole
 * and Manager.RevokeRole (features/rbac/manager.go) run ValidateSensitiveOperation
 * before any store write and refuse with ErrJustificationRequired unless the context
 * carries a justification, which the handler reads from the X-Justification header and
 * records on the audit event. Both mutations therefore travel through mutationHeaders,
 * which throws on an unusable justification so no privilege change leaves the browser
 * without an operator reason attached.
 */
export async function assignSubjectRole(
  subjectId: string,
  roleId: string,
  justification: string,
): Promise<void> {
  const response = await apiFetch(
    `/api/v1/rbac/subjects/${encodeURIComponent(subjectId)}/roles`,
    {
      method: 'POST',
      headers: mutationHeaders(justification, true),
      body: JSON.stringify({ role_id: roleId }),
    },
  )
  if (!response.ok) {
    const errBody = (await response.json().catch(() => ({}))) as Record<string, unknown>
    const errMsg = errorMessage(errBody) || `Assign failed — ${response.status}`
    if (response.status === 403 && !NON_ESCALATION_FORBIDDEN_CODES.has(errorCode(errBody))) {
      throw new EscalationError(errMsg)
    }
    throw new Error(errMsg)
  }
}

export async function revokeSubjectRole(
  subjectId: string,
  roleId: string,
  justification: string,
  options: { revokeSetUp?: boolean } = {},
): Promise<SetUpRevocation | undefined> {
  const query = options.revokeSetUp === true ? '?revoke_set_up=true' : ''
  const response = await apiFetch(
    `/api/v1/rbac/subjects/${encodeURIComponent(subjectId)}/roles/${encodeURIComponent(roleId)}${query}`,
    { method: 'DELETE', headers: mutationHeaders(justification, false) },
  )
  if (!response.ok) {
    const errBody = (await response.json().catch(() => ({}))) as Record<string, unknown>
    const errMsg = errorMessage(errBody) || `Revoke failed — ${response.status}`
    throw new Error(errMsg)
  }
  if (options.revokeSetUp !== true) return undefined
  const body = (await response.json().catch(() => ({}))) as Record<string, unknown>
  return parseSetUpRevocation(body?.data ?? body)
}
