// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The permission list of one script or workflow version (Epic #6900), as
 * GET and PUT /api/v1/{scripts|workflows}/{id}/versions/{version}/permissions
 * answer it. The PUT carries the approval_hash and revision of the last GET;
 * both routes' writes are presence gated, so apiFetch runs the passkey tap.
 */
import { apiFetch } from '../api/client.ts'

export type VersionPermissionsState = 'edited' | 'received'

/** The list state every kind shares; a kind adds its id field. */
export interface VersionPermissionsCore {
  version: string
  state: VersionPermissionsState
  items: string[]
  basic_set: string[]
  effective: string[]
  /** Absent when received, and when the list is owned by an ancestor tenant. */
  set_by?: string
  set_at?: string
  /** Compare-and-set token; 0 when no record exists. */
  revision: number
  approval_hash: string
}

export interface SetVersionPermissionsBody {
  items: string[]
  approval_hash: string
  revision: number
}

/** A non-ok permissions response; status drives the reload offer on 409. */
export class VersionPermissionsError extends Error {
  readonly status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = 'VersionPermissionsError'
    this.status = status
  }
}

function strictStringArray(value: unknown): string[] | null {
  if (!Array.isArray(value)) return null
  const out: string[] = []
  for (const v of value) {
    if (typeof v !== 'string') return null
    out.push(v)
  }
  return out
}

/**
 * Validates the fields every kind shares; null when any of them is malformed.
 * r is the decoded record; the caller checks its kind's own fields.
 */
export function parseVersionPermissionsCore(
  r: Record<string, unknown>,
): VersionPermissionsCore | null {
  if (typeof r.version !== 'string') return null
  if (r.state !== 'edited' && r.state !== 'received') return null
  const items = strictStringArray(r.items)
  const basic = strictStringArray(r.basic_set)
  const effective = strictStringArray(r.effective)
  if (items === null || basic === null || effective === null) return null
  if (typeof r.revision !== 'number' || !Number.isInteger(r.revision) || r.revision < 0) return null
  if (typeof r.approval_hash !== 'string') return null
  if (r.set_by !== undefined && typeof r.set_by !== 'string') return null
  if (r.set_at !== undefined && typeof r.set_at !== 'string') return null
  const out: VersionPermissionsCore = {
    version: r.version,
    state: r.state,
    items,
    basic_set: basic,
    effective,
    revision: r.revision,
    approval_hash: r.approval_hash,
  }
  if (r.set_by) out.set_by = r.set_by as string
  if (r.set_at) out.set_at = r.set_at as string
  return out
}

/** The server's error message: a plain string or { message } under "error". */
export async function serverErrorMessage(response: Response): Promise<string> {
  const errBody = (await response.json().catch(() => null)) as Record<string, unknown> | null
  const err = errBody?.error
  if (typeof err === 'string') return err
  if (typeof err === 'object' && err !== null) {
    const message = (err as Record<string, unknown>).message
    return typeof message === 'string' ? message : ''
  }
  return ''
}

async function readVersionPermissions<R>(
  response: Response,
  failure: string,
  parse: (value: unknown) => R | null,
): Promise<R> {
  if (!response.ok) {
    throw new VersionPermissionsError(
      (await serverErrorMessage(response)) || `${failure} — ${response.status}`,
      response.status,
    )
  }
  const body = (await response.json().catch(() => null)) as Record<string, unknown> | null
  const parsed = parse(body?.data)
  if (parsed === null)
    throw new VersionPermissionsError('unexpected response shape', response.status)
  return parsed
}

/** GET a permission list route (no tap). */
export async function fetchVersionPermissions<R>(
  path: string,
  parse: (value: unknown) => R | null,
): Promise<R> {
  const response = await apiFetch(path)
  return readVersionPermissions(response, 'Loading permissions failed', parse)
}

/**
 * PUT a permission list route. The write is presence gated; apiFetch runs the
 * passkey tap. A 401 that survives apiFetch means the tap was cancelled or
 * failed: nothing was saved.
 */
export async function putVersionPermissions<R>(
  path: string,
  body: SetVersionPermissionsBody,
  parse: (value: unknown) => R | null,
): Promise<R> {
  const response = await apiFetch(path, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (response.status === 401) {
    throw new VersionPermissionsError(
      'Passkey confirmation was cancelled or failed — nothing was saved',
      401,
    )
  }
  return readVersionPermissions(response, 'Saving permissions failed', parse)
}
