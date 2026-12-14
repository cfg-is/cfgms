// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * useArtifacts (Issue #5456, Epic #5300) — installer artifact upload/delete and
 * signed steward binary publish for the Installer page.
 *
 *   PUT    /api/v1/installer/artifacts/{platform}/{arch}?version=<semver>&signature=<base64>
 *                                                          raw file body, presence tap
 *   DELETE /api/v1/installer/artifacts/{platform}/{arch}   presence tap
 *   POST   /api/v1/installer/{steward-binaries|launchers}/{version}/{platform}/{arch}?signature=<base64>
 *                                                          raw file body, presence tap
 *   POST   .../{version}/{platform}/{arch}/approve          {"sha256": "<hex>"}, presence tap
 *
 * The File (a Blob) is passed as the body, never a stream, so the replay
 * apiFetch performs after the passkey tap re-reads the full bytes. A cancelled
 * ceremony comes back as the original 401 and surfaces as a worded message with
 * no second request.
 */
import { useCallback, useState } from 'react'
import { apiFetch } from '../api/client.ts'

/** Mirrors maxBinaryRequestBodyBytes in validation_middleware.go. */
export const MAX_BODY_BYTES = 64 * 1024 * 1024
export const MAX_BODY_LABEL = '64 MiB'

export const OVERSIZE_MESSAGE = `This file is larger than the ${MAX_BODY_LABEL} limit — nothing was sent.`

export type BinaryKind = 'steward' | 'launcher'

export function kindNoun(kind: BinaryKind): string {
  return kind === 'launcher' ? 'launcher' : 'steward binary'
}

export interface PublishParams {
  kind?: BinaryKind
  version: string
  platform: string
  arch: string
  signature: string
  file: File
}

export interface ApproveParams {
  kind: BinaryKind
  version: string
  platform: string
  arch: string
  sha256: string
}

export interface ApprovalResult {
  version: string
  platform: string
  arch: string
  sha256: string
  approvedBy: string
  approvedAt: string
  created: boolean
}

const SHA256_RE = /^[0-9a-f]{64}$/

/** Lowercases, trims and drops an optional "sha256:" prefix, like `cfg installer approve`; null when not 64 hex. */
export function normalizeSha256(raw: string): string | null {
  const h = raw.trim().replace(/^sha256:/i, '').trim().toLowerCase()
  return SHA256_RE.test(h) ? h : null
}

/** Route builder shared by publish (suffix '') and approve (suffix '/approve'). */
export function binaryPath(kind: BinaryKind, version: string, platform: string, arch: string, suffix = ''): string {
  const segment = kind === 'launcher' ? 'launchers' : 'steward-binaries'
  return (
    `/api/v1/installer/${segment}/${encodeURIComponent(version.trim())}` +
    `/${encodeURIComponent(platform)}/${encodeURIComponent(arch)}${suffix}`
  )
}

export function parseApproval(body: unknown): ApprovalResult | null {
  if (typeof body !== 'object' || body === null) return null
  const d = (body as Record<string, unknown>).data
  if (typeof d !== 'object' || d === null) return null
  const r = d as Record<string, unknown>
  const { version, platform, arch, sha256, approved_by: approvedBy } = r
  if (
    typeof version !== 'string' || version === '' ||
    typeof platform !== 'string' || platform === '' ||
    typeof arch !== 'string' || arch === '' ||
    typeof sha256 !== 'string' || sha256 === '' ||
    typeof approvedBy !== 'string' || approvedBy === ''
  ) {
    return null
  }
  return {
    version,
    platform,
    arch,
    sha256,
    approvedBy,
    approvedAt: typeof r.approved_at === 'string' ? r.approved_at : '',
    created: r.created === true,
  }
}

async function errorCode(response: Response): Promise<string> {
  try {
    const body: unknown = await response.json()
    const err = (body as { error?: unknown } | null)?.error
    if (typeof err === 'object' && err !== null) {
      const code = (err as { code?: unknown }).code
      if (typeof code === 'string') return code
    }
  } catch {
    // no readable body
  }
  return ''
}

export interface UploadParams {
  platform: string
  arch: string
  version: string
  signature: string
  file: File
}

async function failure(response: Response, fallback: string): Promise<string> {
  if (response.status === 401) return 'The passkey check was cancelled — nothing was sent.'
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

function artifactPath(platform: string, arch: string): string {
  return `/api/v1/installer/artifacts/${encodeURIComponent(platform)}/${encodeURIComponent(arch)}`
}

export interface UseArtifacts {
  busy: boolean
  error: string | null
  note: string | null
  upload: (params: UploadParams) => Promise<boolean>
  remove: (platform: string, arch: string) => Promise<boolean>
  publish: (params: PublishParams) => Promise<boolean>
  approve: (params: ApproveParams) => Promise<boolean>
}

export function useArtifacts(onChanged: () => void): UseArtifacts {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [note, setNote] = useState<string | null>(null)

  const run = useCallback(
    async (fallback: string, success: string, send: () => Promise<Response>, refresh: boolean) => {
      setBusy(true)
      setError(null)
      setNote(null)
      try {
        const response = await send()
        if (!response.ok) {
          setError(await failure(response, fallback))
          return false
        }
        setNote(success)
        if (refresh) onChanged()
        return true
      } catch (cause: unknown) {
        setError(cause instanceof Error && cause.message ? cause.message : fallback)
        return false
      } finally {
        setBusy(false)
      }
    },
    [onChanged],
  )

  const upload = useCallback(
    ({ platform, arch, version, signature, file }: UploadParams) => {
      if (version.trim() === '' || signature.trim() === '') {
        setNote(null)
        setError('A version and a publisher signature are required — nothing was sent.')
        return Promise.resolve(false)
      }
      if (file.size > MAX_BODY_BYTES) {
        setNote(null)
        setError(OVERSIZE_MESSAGE)
        return Promise.resolve(false)
      }
      return run(
        'Upload failed',
        `Uploaded the ${platform}/${arch} artifact.`,
        () =>
          apiFetch(
            `${artifactPath(platform, arch)}?signature=${encodeURIComponent(signature.trim())}` +
              `&version=${encodeURIComponent(version.trim())}`,
            {
              method: 'PUT',
              headers: { 'Content-Type': file.type || 'application/octet-stream' },
              body: file,
            },
          ),
        true,
      )
    },
    [run],
  )

  const remove = useCallback(
    (platform: string, arch: string) =>
      run(
        'Delete failed',
        `Deleted the ${platform}/${arch} artifact.`,
        () => apiFetch(artifactPath(platform, arch), { method: 'DELETE' }),
        true,
      ),
    [run],
  )

  const publish = useCallback(
    (p: PublishParams) => {
      if (p.version.trim() === '' || p.platform === '' || p.arch === '' || p.signature.trim() === '') {
        setNote(null)
        setError('Version, platform, architecture and signature are all required — nothing was sent.')
        return Promise.resolve(false)
      }
      if (p.file.size > MAX_BODY_BYTES) {
        setNote(null)
        setError(OVERSIZE_MESSAGE)
        return Promise.resolve(false)
      }
      const kind = p.kind ?? 'steward'
      const path = `${binaryPath(kind, p.version, p.platform, p.arch)}?signature=${encodeURIComponent(p.signature.trim())}`
      return run(
        'Publish failed',
        `Published ${kindNoun(kind)} ${p.version.trim()} for ${p.platform}/${p.arch}.`,
        () =>
          apiFetch(path, {
            method: 'POST',
            headers: { 'Content-Type': p.file.type || 'application/octet-stream' },
            body: p.file,
          }),
        false,
      )
    },
    [run],
  )

  const approve = useCallback(
    async (p: ApproveParams) => {
      const sha256 = normalizeSha256(p.sha256)
      if (p.version.trim() === '' || p.platform === '' || p.arch === '') {
        setNote(null)
        setError('Version, platform and architecture are required — nothing was sent.')
        return false
      }
      if (sha256 === null) {
        setNote(null)
        setError('The SHA-256 must be 64 hex characters — nothing was sent.')
        return false
      }
      const noun = kindNoun(p.kind)
      const label = `${noun} ${p.version.trim()} ${p.platform}/${p.arch}`
      setBusy(true)
      setError(null)
      setNote(null)
      try {
        const response = await apiFetch(binaryPath(p.kind, p.version, p.platform, p.arch, '/approve'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ sha256 }),
        })
        if (!response.ok) {
          // Branch on the controller's error code, not the bare status: a 503
          // also answers SERVICE_UNAVAILABLE (binary storage down) and a 404 can
          // come from a route that never reached the handler. Anything without a
          // recognised code takes the generic path with the server's message.
          switch (await errorCode(response.clone())) {
            case 'HASH_MISMATCH':
              setError(`The SHA-256 does not match the published ${label} — nothing was approved.`)
              break
            case 'BINARY_NOT_FOUND':
              setError(`No published ${label} was found — publish it first.`)
              break
            case 'APPROVAL_UNAVAILABLE':
            case 'AUDIT_UNAVAILABLE':
              setError('Approval is temporarily unavailable (approval store or audit log) — try again shortly.')
              break
            default:
              setError(await failure(response, 'Approve failed'))
          }
          return false
        }
        const parsed = parseApproval(await response.json())
        if (parsed === null) {
          setError('Approve failed — the controller returned an unexpected response.')
          return false
        }
        const done = `${noun} ${parsed.version} ${parsed.platform}/${parsed.arch} (approved by ${parsed.approvedBy})`
        setNote(parsed.created ? `Approved ${done}.` : `Already approved ${done}.`)
        return true
      } catch (cause: unknown) {
        setError(cause instanceof Error && cause.message ? cause.message : 'Approve failed')
        return false
      } finally {
        setBusy(false)
      }
    },
    [],
  )

  return { busy, error, note, upload, remove, publish, approve }
}
