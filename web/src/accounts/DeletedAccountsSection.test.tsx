// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The "Deleted accounts" tab on the accounts screen (Issue #6490): the list of deleted
 * accounts in the caller's scope, and "Revoke what this person set up" with the same
 * confirmation and outcome display as the live-account revoke.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import AccountsView from './AccountsView.tsx'
import { withSessionProbe } from '../test/sessionProbe.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', withSessionProbe(fetchMock))
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
})

const GONE = { id: 'gone-1', username: 'alice', tenant_id: 'acme-corp', deleted_at: '2026-03-01T10:00:00Z' }
const ROOT_GONE = { id: 'gone-2', username: 'op', tenant_id: 'root', root_scope: true, deleted_at: '2026-02-01T10:00:00Z' }
const ITEM = { id: 'trg-1', name: 'nightly-report', type: 'schedule', tenant_id: 'acme-corp', status: 'active' }

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

interface Sent {
  method: string
  url: string
}

function route(opts: {
  list?: () => Response
  revoke?: () => Response
}): Sent[] {
  const sent: Sent[] = []
  fetchMock.mockImplementation((input, init) => {
    const url = String(input)
    const method = init?.method ?? 'GET'
    sent.push({ method, url })
    if (method === 'GET' && url === '/api/v1/deleted-accounts') {
      return Promise.resolve(opts.list ? opts.list() : json(200, { data: { deleted_accounts: [GONE, ROOT_GONE], skipped: 0 } }))
    }
    if (method === 'GET' && url.startsWith('/api/v1/deleted-accounts/') && url.endsWith('/set-up')) {
      return Promise.resolve(json(200, { data: { username: 'alice', set_up: [ITEM] } }))
    }
    if (method === 'POST' && url.endsWith('/revoke-set-up')) {
      return Promise.resolve(
        opts.revoke ? opts.revoke() : json(200, { data: { id: 'gone-1', username: 'alice', revoked_set_up: ['trg-1'], publications_revoked: true } }),
      )
    }
    if (method === 'GET' && url.startsWith('/api/v1/accounts')) return Promise.resolve(json(200, { data: [] }))
    if (method === 'GET' && url.includes('/rbac/')) return Promise.resolve(json(200, { data: [] }))
    return Promise.resolve(json(404, { error: { message: 'unexpected ' + method + ' ' + url } }))
  })
  return sent
}

async function click(testId: string) {
  await act(async () => {
    fireEvent.click(screen.getByTestId(testId))
  })
}

async function openTab() {
  render(
    <MemoryRouter>
      <AuthProvider>
        <AccountsView />
      </AuthProvider>
    </MemoryRouter>,
  )
  await click('tab-deleted')
}

const writes = (sent: Sent[]) => sent.filter((s) => s.method !== 'GET')

describe('the deleted accounts tab', () => {
  it('is not loaded until it is opened', async () => {
    const sent = route({})
    render(
      <MemoryRouter>
        <AuthProvider>
          <AccountsView />
        </AuthProvider>
      </MemoryRouter>,
    )
    await waitFor(() => expect(sent.some((s) => s.url.startsWith('/api/v1/accounts'))).toBe(true))
    expect(sent.some((s) => s.url.startsWith('/api/v1/deleted-accounts'))).toBe(false)
  })

  it('lists the deleted accounts with their tenant and the root scope', async () => {
    route({})
    await openTab()
    await waitFor(() => expect(screen.getAllByTestId('deleted-account-row')).toHaveLength(2))
    const rows = screen.getAllByTestId('deleted-account-row')
    expect(rows[0]).toHaveTextContent('alice')
    expect(rows[0]).toHaveTextContent('acme-corp')
    expect(rows[0]).toHaveTextContent('gone-1')
    expect(rows[1]).toHaveTextContent('root (root scope)')
    expect(screen.getByTestId('deleted-accounts')).toHaveTextContent('keep verifying, until you revoke what that person set up')
    expect(screen.queryByTestId('deleted-accounts-skipped')).toBeNull()
  })

  it('says how many stored records could not be read, without naming them', async () => {
    route({ list: () => json(200, { data: { deleted_accounts: [], skipped: 2 } }) })
    await openTab()
    await waitFor(() => expect(screen.getByTestId('deleted-accounts-skipped')).toBeInTheDocument())
    expect(screen.getByTestId('deleted-accounts-skipped')).toHaveTextContent('2 stored deleted-account records could not be read')
    expect(screen.getByTestId('deleted-accounts-empty')).toBeInTheDocument()
  })

  it('shows the error when the list cannot be loaded', async () => {
    route({ list: () => json(403, { error: { code: 'FORBIDDEN', message: 'permission denied' } }) })
    await openTab()
    await waitFor(() => expect(screen.getByTestId('deleted-accounts-error')).toHaveTextContent('permission denied'))
  })

  it('renders a hostile username as text', async () => {
    route({ list: () => json(200, { data: { deleted_accounts: [{ ...GONE, username: '<img src=x onerror=alert(1)>' }] } }) })
    await openTab()
    await waitFor(() => expect(screen.getByTestId('deleted-account-row')).toHaveTextContent('<img src=x onerror=alert(1)>'))
    expect(screen.getByTestId('deleted-account-row').querySelector('img')).toBeNull()
  })
})

describe('revoke what a deleted person set up', () => {
  it('confirms with what it covers, then revokes and shows the outcome', async () => {
    const sent = route({})
    await openTab()
    await waitFor(() => expect(screen.getAllByTestId('deleted-account-row')).toHaveLength(2))
    await act(async () => {
      fireEvent.click(screen.getAllByTestId('deleted-account-revoke-set-up-btn')[0]!)
    })
    expect(screen.getByTestId('deleted-revoke-set-up-overlay')).toHaveTextContent('Revoke what this person set up?')
    expect(screen.getByTestId('deleted-revoke-set-up-overlay')).toHaveTextContent('every workflow version they published')
    expect(screen.getByTestId('deleted-revoke-set-up-overlay')).toHaveTextContent(
      'in every tenant, and every workflow version they published; the list below names only those in tenants you can see',
    )
    await waitFor(() => expect(screen.getByTestId('set-up-item')).toHaveTextContent('nightly-report'))
    expect(sent.some((s) => s.method === 'GET' && s.url === '/api/v1/deleted-accounts/gone-1/set-up')).toBe(true)
    expect(writes(sent)).toHaveLength(0)

    await click('deleted-revoke-set-up-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-result-summary')).toBeInTheDocument())
    expect(writes(sent)).toEqual([{ method: 'POST', url: '/api/v1/deleted-accounts/gone-1/revoke-set-up' }])
    expect(screen.getByTestId('set-up-result-summary')).toHaveTextContent(
      'alice: Revoked 1 schedule and trigger: trg-1. Revoked the workflow versions this person published.',
    )
    expect(screen.queryByTestId('deleted-revoke-set-up-overlay')).toBeNull()
  })

  it('cancel sends nothing', async () => {
    const sent = route({})
    await openTab()
    await waitFor(() => expect(screen.getAllByTestId('deleted-account-row')).toHaveLength(2))
    fireEvent.click(screen.getAllByTestId('deleted-account-revoke-set-up-btn')[1]!)
    fireEvent.click(screen.getByText('Cancel'))
    expect(writes(sent)).toHaveLength(0)
    expect(screen.queryByTestId('deleted-revoke-set-up-overlay')).toBeNull()
  })

  it('shows an incomplete revocation with what failed and retries it', async () => {
    let n = 0
    const sent = route({
      revoke: () => {
        n += 1
        return n === 1
          ? json(200, { data: { id: 'gone-1', revoked_set_up: [], revoke_failed: ['trg-1'], publications_revoked: false, revoke_incomplete: true } })
          : json(200, { data: { id: 'gone-1', revoked_set_up: ['trg-1'], publications_revoked: true } })
      },
    })
    await openTab()
    await waitFor(() => expect(screen.getAllByTestId('deleted-account-row')).toHaveLength(2))
    fireEvent.click(screen.getAllByTestId('deleted-account-revoke-set-up-btn')[0]!)
    await click('deleted-revoke-set-up-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-incomplete')).toHaveTextContent('trg-1 could not be revoked'))
    expect(screen.getByTestId('set-up-publications-not-revoked')).toBeInTheDocument()
    expect(screen.queryByTestId('set-up-deleted-note')).toBeNull()
    await click('set-up-retry-btn')
    await waitFor(() => expect(screen.queryByTestId('set-up-incomplete')).toBeNull())
    expect(writes(sent)).toHaveLength(2)
    expect(writes(sent)[1]).toEqual({ method: 'POST', url: '/api/v1/deleted-accounts/gone-1/revoke-set-up' })
  })

  it('a controller that does not say whether the publications were revoked is incomplete', async () => {
    route({ revoke: () => json(200, { data: { id: 'gone-1', revoked_set_up: [] } }) })
    await openTab()
    await waitFor(() => expect(screen.getAllByTestId('deleted-account-row')).toHaveLength(2))
    fireEvent.click(screen.getAllByTestId('deleted-account-revoke-set-up-btn')[0]!)
    await click('deleted-revoke-set-up-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-publications-unknown')).toBeInTheDocument())
  })

  it('keeps the dialog open and says why when the controller refuses', async () => {
    route({ revoke: () => json(404, { error: { code: 'ACCOUNT_NOT_FOUND', message: 'Account not found' } }) })
    await openTab()
    await waitFor(() => expect(screen.getAllByTestId('deleted-account-row')).toHaveLength(2))
    fireEvent.click(screen.getAllByTestId('deleted-account-revoke-set-up-btn')[0]!)
    await click('deleted-revoke-set-up-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('deleted-revoke-set-up-error')).toHaveTextContent('Account not found'))
    expect(screen.getByTestId('deleted-revoke-set-up-overlay')).toBeInTheDocument()
  })
})

describe('a list that failed to load', () => {
  it('loads again on Retry', async () => {
    let n = 0
    route({
      list: () => {
        n += 1
        return n === 1
          ? json(500, { error: { code: 'STORE_ERROR', message: 'Failed to list deleted accounts' } })
          : json(200, { data: { deleted_accounts: [GONE] } })
      },
    })
    await openTab()
    await waitFor(() => expect(screen.getByTestId('deleted-accounts-error')).toBeInTheDocument())
    await click('deleted-accounts-reload-btn')
    await waitFor(() => expect(screen.getAllByTestId('deleted-account-row')).toHaveLength(1))
  })
})
