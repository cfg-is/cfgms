// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The network edge of view tests that need a signed-in account and a presence
 * tap: the answers of the session, account and presence routes, over a stubbed
 * global fetch. The real AuthProvider, apiFetch and StepUpModal run above it.
 */
import { act, fireEvent, screen, waitFor } from '@testing-library/react'
import { vi } from 'vitest'

export const tapToken = 'tap-token-1'

export function jsonResponse(status: number, body: unknown = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

export const data = (value: unknown, status = 200) => jsonResponse(status, { data: value })
export const refused = (status: number, code: string, message: string) =>
  jsonResponse(status, { error: { code, message } })

export interface Sent {
  url: string
  method: string
  justification: string | null
  body: unknown
}

export interface ConsoleServer {
  /** The account of the session: 'root', or the permissions of a tenant account; null is unreadable. */
  account?: 'root' | string[] | null
  /** A promise holds the answer back until it resolves. */
  read: (url: string) => Response | Promise<Response>
  /** Answers a write that carries the presence token. */
  write?: (sent: Sent) => Response | Promise<Response>
  /** Writes that are answered without a tap, so that two can be under way at once. */
  untapped?: boolean
}

/** Stubs fetch and the authenticator; returns the writes that carried the token. */
export function serveConsole({ account = 'root', read, write, untapped = false }: ConsoleServer): Sent[] {
  const writes: Sent[] = []
  const buffer = new TextEncoder().encode('bytes').buffer as ArrayBuffer
  vi.stubGlobal('navigator', {
    credentials: {
      get: vi.fn().mockResolvedValue({
        id: 'cred',
        type: 'public-key',
        rawId: buffer,
        response: { clientDataJSON: buffer, authenticatorData: buffer, signature: buffer, userHandle: null },
      }),
    },
  })
  vi.stubGlobal(
    'fetch',
    vi.fn<typeof fetch>((input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      const answer = (response: Response | Promise<Response>) => Promise.resolve(response)
      if (url === '/api/v1/web/session') {
        return answer(data({ username: 'sam', tenant_id: 'acme-corp', root_scope: account === 'root' }))
      }
      if (url === '/api/v1/accounts/sam') {
        return answer(
          Array.isArray(account)
            ? data({ id: 'u1', username: 'sam', permissions: account })
            : refused(403, 'INSUFFICIENT_PERMISSIONS', 'Insufficient permissions'),
        )
      }
      if (url.includes('presence/begin')) return answer(data({ publicKey: { challenge: 'Y2g', rpId: 'localhost' } }))
      if (url.includes('presence/finish')) return answer(data({ presence_token: tapToken, expires_in: 30 }))
      if (method === 'GET') return answer(read(url))
      const headers = new Headers(init?.headers)
      if (!untapped && headers.get('X-Presence-Token') !== tapToken) {
        return answer(
          new Response('{}', {
            status: 401,
            headers: { 'WWW-Authenticate': 'CFGMS-StepUp required="strong", presence="required", permission="p"' },
          }),
        )
      }
      const sent = {
        url,
        method,
        justification: headers.get('X-Justification'),
        body: typeof init?.body === 'string' ? (JSON.parse(init.body) as unknown) : null,
      }
      writes.push(sent)
      return answer(write?.(sent) ?? jsonResponse(404))
    }),
  )
  return writes
}

/** Confirms the passkey dialog. */
export async function tap() {
  const button = await waitFor(() => screen.getByTestId('step-up-verify-btn'))
  await act(async () => {
    fireEvent.click(button)
  })
}

/** Cancels the passkey dialog. */
export async function cancelTap() {
  await waitFor(() => screen.getByTestId('step-up-verify-btn'))
  await act(async () => {
    fireEvent.click(screen.getByTestId('step-up-cancel-btn'))
  })
}
