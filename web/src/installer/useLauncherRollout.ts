// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * useLauncherRollout (Epic #6896) — the launcher version declared for one
 * steward or one tenant (named by its tenant ID), for the Installer page.
 *
 *   GET  /api/v1/launcher-rollout?steward_id=<id>|tenant_id=<id>
 *   POST /api/v1/launcher-rollout            {steward_id|tenant_id, version}  passkey tap
 *   POST /api/v1/launcher-rollout/halt       {steward_id|tenant_id}           tap-exempt
 *   POST /api/v1/launcher-rollout/rollback   {steward_id|tenant_id, version}  tap-exempt
 *
 * Every success answers the declaration inside the standard envelope
 * {"data": {steward_id|tenant_id, version, allow_downgrade, declared}}.
 * Exactly one of steward_id / tenant_id is sent. apiFetch runs the step-up
 * ceremony; a cancelled one comes back as the original 401 and surfaces as a
 * worded message with no second request.
 */
import { useCallback, useRef, useState } from 'react'
import { apiFetch, unwrapEnvelope } from '../api/client.ts'

export type LauncherTargetKind = 'steward' | 'tenant'

export interface LauncherTarget {
  kind: LauncherTargetKind
  value: string
}

export interface LauncherDeclaration {
  stewardId: string
  tenantId: string
  version: string
  allowDowngrade: boolean
  declared: boolean
}

// Mirrors the server pattern exactly. The optional group has one unambiguous
// continuation, so it cannot backtrack catastrophically.
// eslint-disable-next-line security/detect-unsafe-regex
const VERSION_RE = /^v\d+\.\d+\.\d+(-[a-zA-Z0-9][a-zA-Z0-9.-]*)?$/

/** What the stewards under a halted level do from then on (the halt success note). */
export const LAUNCHER_HALTED_NOTE =
  'Launcher rollout halted. Stewards under this level no longer place the removed version, now or when they ' +
  'reconnect. A change a steward already placed finishes or rolls back as usual, and stewards keep the launcher ' +
  "they run; a declaration at another level (a parent tenant or the steward's own) still applies."

/** True when the (trimmed) text is a v-prefixed semantic version (as the server requires). */
export function isValidLauncherVersion(raw: string): boolean {
  return VERSION_RE.test(raw.trim())
}

export function parseLauncherDeclaration(body: unknown): LauncherDeclaration | null {
  if (typeof body !== 'object' || body === null) return null
  const d = body as Record<string, unknown>
  if (typeof d.declared !== 'boolean') return null
  const str = (v: unknown) => (typeof v === 'string' ? v : '')
  return {
    stewardId: str(d.steward_id),
    tenantId: str(d.tenant_id),
    version: str(d.version),
    allowDowngrade: d.allow_downgrade === true,
    declared: d.declared,
  }
}

function targetBody(target: LauncherTarget): Record<string, string> {
  return target.kind === 'steward'
    ? { steward_id: target.value.trim() }
    : { tenant_id: target.value.trim() }
}

export function launcherQuery(target: LauncherTarget): string {
  const key = target.kind === 'steward' ? 'steward_id' : 'tenant_id'
  return `${key}=${encodeURIComponent(target.value.trim())}`
}

async function failure(response: Response, fallback: string, passkey: boolean): Promise<string> {
  if (response.status === 401) {
    return passkey
      ? 'The passkey check was cancelled — nothing was sent.'
      : 'You are not signed in or your session expired — sign in and try again.'
  }
  try {
    const body: unknown = await response.json()
    const err = (body as { error?: { message?: unknown } | unknown } | null)?.error
    const message = typeof err === 'object' && err !== null ? (err as { message?: unknown }).message : err
    if (typeof message === 'string' && message !== '') return `${fallback} — ${message}`
  } catch {
    // fall through to the status-only message
  }
  return `${fallback} — ${response.status}`
}

export interface UseLauncherRollout {
  declaration: LauncherDeclaration | null
  busy: boolean
  error: string | null
  note: string | null
  load: (target: LauncherTarget) => Promise<void>
  rollOut: (target: LauncherTarget, version: string) => Promise<void>
  halt: (target: LauncherTarget) => Promise<void>
  rollBack: (target: LauncherTarget, version: string) => Promise<void>
  /** Drops the shown declaration, error and note (the target changed). */
  reset: () => void
}

export function useLauncherRollout(): UseLauncherRollout {
  const [declaration, setDeclaration] = useState<LauncherDeclaration | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [note, setNote] = useState<string | null>(null)
  // Sequence id: only the newest request may write state, so a slow response
  // for a previous target never lands under the current one.
  const seq = useRef(0)

  const run = useCallback(
    async (fallback: string, successNote: string | null, request: () => Promise<Response>, passkey = false) => {
      const mine = ++seq.current
      const current = () => mine === seq.current
      setBusy(true)
      setError(null)
      setNote(null)
      try {
        const response = await request()
        if (!response.ok) {
          const message = await failure(response, fallback, passkey)
          if (current()) setError(message)
          return
        }
        const parsed = parseLauncherDeclaration(unwrapEnvelope(await response.json()))
        if (!current()) return
        if (parsed === null) {
          setError(`${fallback} — unexpected response`)
          return
        }
        setDeclaration(parsed)
        setNote(successNote)
      } catch (cause: unknown) {
        if (current()) setError(cause instanceof Error && cause.message ? cause.message : fallback)
      } finally {
        if (current()) setBusy(false)
      }
    },
    [],
  )

  const post = (path: string, body: Record<string, string>) =>
    apiFetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    })

  const load = useCallback(
    (target: LauncherTarget) =>
      run('Could not read the launcher declaration', null, () =>
        apiFetch(`/api/v1/launcher-rollout?${launcherQuery(target)}`),
      ),
    [run],
  )
  const rollOut = useCallback(
    (target: LauncherTarget, version: string) =>
      run('Launcher rollout failed', `Launcher ${version.trim()} declared.`, () =>
        post('/api/v1/launcher-rollout', { ...targetBody(target), version: version.trim() }),
        true,
      ),
    [run],
  )
  const halt = useCallback(
    (target: LauncherTarget) =>
      run('Halt failed', LAUNCHER_HALTED_NOTE, () =>
        post('/api/v1/launcher-rollout/halt', targetBody(target)),
      ),
    [run],
  )
  const rollBack = useCallback(
    (target: LauncherTarget, version: string) =>
      run('Rollback failed', `Rollback to ${version.trim()} authorized.`, () =>
        post('/api/v1/launcher-rollout/rollback', { ...targetBody(target), version: version.trim() }),
      ),
    [run],
  )
  const reset = useCallback(() => {
    seq.current++
    setBusy(false)
    setDeclaration(null)
    setError(null)
    setNote(null)
  }, [])

  return { declaration, busy, error, note, load, rollOut, halt, rollBack, reset }
}
