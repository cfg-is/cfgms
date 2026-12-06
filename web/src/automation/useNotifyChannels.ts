// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Notify channel hooks (Epic #6490).
 *
 * Endpoints covered:
 *   GET    /api/v1/automation/notify-channels        → useNotifyChannelList (notify-channel:read)
 *   POST   /api/v1/automation/notify-channels        → createNotifyChannel (Strong step-up + presence tap)
 *   DELETE /api/v1/automation/notify-channels/{id}   → removeNotifyChannel (Strong step-up, no tap)
 *
 * Step-up and the presence tap are handled transparently by the apiFetch
 * interceptor (StepUpModal); this module never reads or sends a presence token.
 *
 * The API never returns the destination URL or its hash. The URL is sent once, in the
 * create body, and is not stored, logged or put in any message this module builds. Every
 * wire value is coerced through a parse* validator and rendered as JSX text only.
 */
import { useCallback, useEffect, useState } from 'react'
import { apiFetch, unwrapEnvelope } from '../api/client.ts'

const channelsPath = '/api/v1/automation/notify-channels'

/** Limits mirrored from the controller (features/controller/api/notify_channel_store.go), in BYTES; the server stays authoritative. */
export const notifyChannelMaxNameBytes = 128
export const notifyChannelMaxURLBytes = 2048

export interface NotifyChannel {
  id: string
  tenant_id: string
  name: string
  /** Scheme and host of the registered address; never the full URL. */
  display: string
  created_by: string
  created_at: string
}

export interface NotifyChannelCreateInput {
  name: string
  url: string
  /** Empty means the caller's own tenant (the controller's default). */
  tenantId: string
}

function str(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

/* A record needs a string id, tenant and name; any other shape is dropped, not repaired. */
export function parseNotifyChannel(value: unknown): NotifyChannel | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null
  const r = value as Record<string, unknown>
  const id = str(r.id)
  const tenantId = str(r.tenant_id)
  const name = str(r.name)
  if (!id || !tenantId || !name) return null
  return {
    id,
    tenant_id: tenantId,
    name,
    display: str(r.display),
    created_by: str(r.created_by),
    created_at: str(r.created_at),
  }
}

/** Accepts the list payload `{ channels, count }`; a null `channels` is an empty list, anything else malformed throws. */
export function parseNotifyChannelList(data: unknown): NotifyChannel[] {
  if (typeof data !== 'object' || data === null || Array.isArray(data)) throw new Error('unexpected response shape')
  const channels = (data as Record<string, unknown>).channels
  if (channels === null) return []
  if (!Array.isArray(channels)) throw new Error('unexpected response shape')
  const list: NotifyChannel[] = []
  for (const item of channels) {
    const parsed = parseNotifyChannel(item)
    if (parsed !== null) list.push(parsed)
  }
  return list
}

function byteLength(s: string): number {
  return new TextEncoder().encode(s).length
}

// Control characters and Unicode format characters (bidi overrides, zero-width): hidden in a table or terminal.
const hiddenNameChar = /[\p{Cc}\p{Cf}]/u

/** Characters a channel address must not carry in the clear: quote, backslash, space, control, non-ASCII. */
function hasUnsafeAddressChar(u: string): boolean {
  for (let i = 0; i < u.length; i++) {
    const c = u.charCodeAt(i)
    if (c === 0x22 || c === 0x5c || c <= 0x20 || c >= 0x7f) return true
  }
  return false
}

/**
 * Client-side check that mirrors the controller's registration rules so the
 * common mistakes fail without a presence tap; the server stays authoritative.
 * One message per rule. Returns an error message, or null when the input looks
 * acceptable. A message never contains the address.
 */
export function validateNotifyChannelInput(name: string, url: string): string | null {
  const n = name.trim()
  if (n === '') return 'Name is required'
  if (byteLength(n) > notifyChannelMaxNameBytes) return `Name must be at most ${notifyChannelMaxNameBytes} bytes`
  if (hiddenNameChar.test(n)) return 'Name must not contain control or formatting characters'
  const u = url.trim()
  if (u === '') return 'Address is required'
  if (byteLength(u) > notifyChannelMaxURLBytes) return `Address must be at most ${notifyChannelMaxURLBytes} bytes`
  if (u.includes('{{')) return 'Address must not contain a template ({{)'
  if (hasUnsafeAddressChar(u)) {
    return 'Address must not contain a quote, a backslash, a space, a control character or a non-ASCII character. Percent-encode it.'
  }
  if (!/^https:\/\//i.test(u)) return 'Address must start with https://'
  const authority = u.slice('https://'.length).split(/[/?#]/, 1)[0] ?? ''
  if (authority.includes('@')) return 'Address must not carry user information (user:password@)'
  if (authority === '' || authority.startsWith(':')) return 'Address needs a host'
  return null
}

/**
 * Message for a refused request. The controller's 400 text names the rule and
 * never repeats the address; anything it does echo of `redact` is removed
 * anyway. `notDone` says what did not happen on a 503.
 */
export class NotifyChannelError extends Error {
  /** The controller answered that the channel does not exist (404 NOTIFY_CHANNEL_NOT_FOUND). */
  readonly notFound: boolean
  constructor(message: string, notFound = false) {
    super(message)
    this.notFound = notFound
  }
}

const networkMessage = 'The request could not be sent. Check the connection and try again.'

async function sendOrFail(send: () => Promise<Response>): Promise<Response> {
  try {
    return await send()
  } catch {
    // The browser's own text is not shown.
    throw new NotifyChannelError(networkMessage)
  }
}

async function failure(
  response: Response,
  fallback: string,
  notDone: string,
  redact: string[],
  kind: 'create' | 'remove',
): Promise<NotifyChannelError> {
  const message = await failureMessage(response, fallback, notDone, redact, kind)
  return new NotifyChannelError(message, message === notFoundMessage)
}

const notFoundMessage = 'This channel was not found; it may already have been removed.'

async function failureMessage(
  response: Response,
  fallback: string,
  notDone: string,
  redact: string[],
  kind: 'create' | 'remove',
): Promise<string> {
  const body = (await response.json().catch(() => null)) as Record<string, unknown> | null
  const err = body?.error
  let code = ''
  let message = ''
  if (typeof err === 'object' && err !== null) {
    code = str((err as Record<string, unknown>).code)
    message = str((err as Record<string, unknown>).message)
  } else if (typeof err === 'string') {
    message = err
  }
  if (code === '' && typeof body?.code === 'string') code = body.code
  switch (code) {
    case 'NOTIFY_CHANNEL_EXISTS':
      return 'A channel with this name or address is already registered for the tenant. Nothing was saved.'
    case 'NOTIFY_CHANNEL_LIMIT':
      return 'This tenant has reached its limit of notify channels. Remove one first. Nothing was saved.'
    case 'TENANT_NOT_FOUND':
      return 'That tenant was not found or is not available to you. Nothing was saved.'
    case 'NOTIFY_CHANNEL_NOT_FOUND':
      return notFoundMessage
    case 'SERVICE_UNAVAILABLE':
    case 'AUDIT_UNAVAILABLE':
      return `The controller cannot record this change right now, so it was ${notDone}. Try again shortly.`
    default:
      break
  }
  // apiFetch hands back the 401/403 of a presence step the user dismissed or that was refused.
  if (kind === 'create' && (response.status === 401 || (response.status === 403 && code === ''))) {
    return 'The passkey step was not completed. Nothing was saved.'
  }
  if (response.status === 503) return `The controller cannot record this change right now, so it was ${notDone}. Try again shortly.`
  for (const secret of redact) {
    if (secret.length > 0) message = message.split(secret).join('[address]')
  }
  return message !== '' ? message : `${fallback} — ${response.status}`
}

export interface UseNotifyChannelListResult {
  channels: NotifyChannel[]
  loading: boolean
  error: string | null
  retry: () => void
}

interface Outcome {
  key: string
  data?: NotifyChannel[]
  error?: string
}

export function useNotifyChannelList(): UseNotifyChannelListResult {
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<Outcome | null>(null)
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const key = `notify-channels:${attempt}`

  useEffect(() => {
    let cancelled = false
    apiFetch(channelsPath)
      .then(async (response) => {
        if (!response.ok) throw new Error(`GET ${channelsPath} — ${response.status}`)
        const parsed = parseNotifyChannelList(unwrapEnvelope<unknown>(await response.json()))
        if (cancelled) return
        setOutcome({ key, data: parsed })
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setOutcome({
          key,
          error:
            cause instanceof Error && cause.message ? cause.message : `GET ${channelsPath} — request failed`,
        })
      })
    return () => {
      cancelled = true
    }
  }, [key])

  const current = outcome?.key === key ? outcome : null
  return {
    channels: current?.data ?? [],
    loading: current === null,
    error: current?.error ?? null,
    retry,
  }
}

/**
 * Registers a channel. A success status is a success: it returns the channel, or
 * null when the answer body cannot be read (the channel IS saved). Any other
 * outcome throws a NotifyChannelError with the sentence to show.
 */
export async function createNotifyChannel(input: NotifyChannelCreateInput): Promise<NotifyChannel | null> {
  const body: Record<string, string> = { name: input.name, url: input.url }
  if (input.tenantId !== '') body.tenant_id = input.tenantId
  const response = await sendOrFail(() =>
    apiFetch(channelsPath, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  )
  if (!response.ok) throw await failure(response, 'Create failed', 'not saved', [input.url, input.url.trim()], 'create')
  return parseNotifyChannel(unwrapEnvelope<unknown>(await response.json().catch(() => null)))
}

export async function removeNotifyChannel(id: string): Promise<void> {
  const response = await sendOrFail(() => apiFetch(`${channelsPath}/${encodeURIComponent(id)}`, { method: 'DELETE' }))
  if (!response.ok) throw await failure(response, 'Remove failed', 'not removed', [], 'remove')
}
