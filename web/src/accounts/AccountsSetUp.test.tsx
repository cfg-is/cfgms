// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The "also revoke what this person set up" choice on the accounts screen (Issue #6490):
 * off by default and not sent, sent when checked on disable, permission removal, role
 * removal and delete; the list of what it covers; the result and the retry; and the
 * standalone action.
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

const ACCOUNT = {
  id: 'acc-1',
  username: 'alice',
  tenant_id: 'tenant-a',
  permissions: ['steward:list', 'steward:read'],
  created_at: '2026-01-01T00:00:00Z',
  has_outstanding_enrollment_link: false,
}

const ITEM = { id: 'trg-1', name: 'nightly-report', type: 'schedule', tenant_id: 'acme-corp', status: 'active' }

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

interface Sent {
  method: string
  url: string
  body: Record<string, unknown> | undefined
}

/** Routes every request by method and path; `setUp` answers GET .../set-up, `answer` the writes. */
function route(opts: {
  setUp?: () => Response
  answer?: (method: string, url: string) => Response | undefined
  subjectRoles?: object[]
}): Sent[] {
  const sent: Sent[] = []
  fetchMock.mockImplementation((input, init) => {
    const url = String(input)
    const method = init?.method ?? 'GET'
    sent.push({ method, url, body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined })
    const custom = opts.answer?.(method, url)
    if (custom !== undefined) return Promise.resolve(custom)
    if (method === 'GET' && url.endsWith('/set-up')) {
      return Promise.resolve(opts.setUp ? opts.setUp() : json(200, { data: { username: 'alice', set_up: [] } }))
    }
    if (method === 'GET' && url.includes('/rbac/subjects/')) {
      return Promise.resolve(json(200, { data: opts.subjectRoles ?? [] }))
    }
    if (method === 'GET' && url.includes('/rbac/roles')) return Promise.resolve(json(200, { data: [] }))
    if (method === 'GET' && url.includes('/rbac/permissions')) return Promise.resolve(json(200, { data: [] }))
    if (method === 'GET' && url.startsWith('/api/v1/accounts')) return Promise.resolve(json(200, { data: [ACCOUNT] }))
    if (method === 'PUT') return Promise.resolve(json(200, { data: ACCOUNT }))
    if (method === 'DELETE') return Promise.resolve(json(200, { data: { username: 'alice', deleted: true } }))
    return Promise.resolve(json(404, { error: { message: 'unexpected ' + method + ' ' + url } }))
  })
  return sent
}

function renderView() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <AccountsView />
      </AuthProvider>
    </MemoryRouter>,
  )
}

async function ready() {
  renderView()
  await waitFor(() => expect(screen.getByTestId('accounts-table')).toBeInTheDocument())
}

const writes = (sent: Sent[]) => sent.filter((s) => s.method !== 'GET')

async function click(testId: string) {
  await act(async () => {
    fireEvent.click(screen.getByTestId(testId))
  })
}

describe('the choice on disable', () => {
  it('is off by default and the flag is not sent', async () => {
    const sent = route({})
    await ready()
    await click('account-toggle-disable-btn')
    expect(screen.getByTestId('set-up-choice-checkbox')).not.toBeChecked()
    expect(screen.getByTestId('set-up-choice')).toHaveTextContent(
      'Also revoke the schedules, triggers and workflow publications this person set up',
    )
    expect(screen.getByTestId('set-up-choice')).toHaveTextContent('workflow versions they published keep verifying')
    await click('disable-confirm-btn')
    await waitFor(() => expect(writes(sent)).toHaveLength(1))
    expect(writes(sent)[0]!.body).toEqual({ disabled: true })
    expect(screen.queryByTestId('set-up-result')).toBeNull()
  })

  it('sends revoke_set_up when checked and shows how many were revoked', async () => {
    const sent = route({
      answer: (m) =>
        m === 'PUT'
          ? json(200, {
              data: { ...ACCOUNT, disabled: true, revoked_set_up: ['trg-1', 'trg-2'], publications_revoked: true },
            })
          : undefined,
    })
    await ready()
    await click('account-toggle-disable-btn')
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click('disable-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-result-summary')).toBeInTheDocument())
    expect(writes(sent)[0]!.body).toEqual({ disabled: true, revoke_set_up: true })
    expect(screen.getByTestId('set-up-result-summary')).toHaveTextContent(
      'alice: Revoked 2 schedules and triggers: trg-1, trg-2. Revoked the workflow versions this person published.',
    )
    expect(screen.queryByTestId('set-up-incomplete')).toBeNull()
  })

  it('does not offer the choice when enabling', async () => {
    const sent = route({
      answer: (m, u) => (m === 'GET' && u === '/api/v1/accounts' ? json(200, { data: [{ ...ACCOUNT, disabled: true }] }) : undefined),
    })
    await ready()
    await click('account-toggle-disable-btn')
    expect(screen.queryByTestId('set-up-choice')).toBeNull()
    await click('disable-confirm-btn')
    await waitFor(() => expect(writes(sent)).toHaveLength(1))
    expect(writes(sent)[0]!.body).toEqual({ disabled: false })
    expect(sent.some((s) => s.url.endsWith('/set-up'))).toBe(false)
  })
})

describe('the list of what is covered', () => {
  it('shows name, type, tenant and status', async () => {
    route({ setUp: () => json(200, { data: { username: 'alice', set_up: [ITEM] } }) })
    await ready()
    await click('account-toggle-disable-btn')
    const row = await screen.findByTestId('set-up-item')
    expect(row).toHaveTextContent('nightly-report')
    expect(row).toHaveTextContent('schedule')
    expect(row).toHaveTextContent('acme-corp')
    expect(row).toHaveTextContent('active')
  })

  it('says so when the person owns nothing the caller can see', async () => {
    route({})
    await ready()
    await click('account-toggle-disable-btn')
    expect(await screen.findByTestId('set-up-empty')).toHaveTextContent(
      'This person owns no schedules or triggers you can see.',
    )
  })

  it('a failed list read does not block the change and keeps the choice', async () => {
    const sent = route({ setUp: () => json(500, { error: { message: 'store down' } }) })
    await ready()
    await click('account-toggle-disable-btn')
    expect(await screen.findByTestId('set-up-list-error')).toHaveTextContent('could not be loaded')
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    expect(screen.getByTestId('set-up-choice-checkbox')).toBeChecked()
    await click('disable-confirm-btn')
    await waitFor(() => expect(writes(sent)).toHaveLength(1))
    expect(writes(sent)[0]!.body).toEqual({ disabled: true, revoke_set_up: true })
  })
})

describe('the choice on permission removal', () => {
  async function openEdit() {
    await ready()
    await click('account-edit-btn')
  }

  it('is not offered until a permission is removed, and is not sent unchecked', async () => {
    const sent = route({})
    await openEdit()
    expect(screen.queryByTestId('set-up-choice')).toBeNull()
    fireEvent.change(screen.getByTestId('edit-permissions-input'), { target: { value: 'steward:list, steward:read, x:y' } })
    expect(screen.queryByTestId('set-up-choice')).toBeNull()
    fireEvent.change(screen.getByTestId('edit-permissions-input'), { target: { value: 'steward:list' } })
    expect(screen.getByTestId('set-up-choice-checkbox')).not.toBeChecked()
    await click('edit-save-btn')
    await waitFor(() => expect(writes(sent)).toHaveLength(1))
    expect(writes(sent)[0]!.body).toEqual({ permissions: ['steward:list'] })
  })

  it('sends revoke_set_up when checked', async () => {
    const sent = route({})
    await openEdit()
    fireEvent.change(screen.getByTestId('edit-permissions-input'), { target: { value: 'steward:list' } })
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click('edit-save-btn')
    await waitFor(() => expect(writes(sent)).toHaveLength(1))
    expect(writes(sent)[0]!.body).toEqual({ permissions: ['steward:list'], revoke_set_up: true })
  })
})

describe('the choice on role removal', () => {
  const role = { id: 'role-1', name: 'fleet-viewer', description: '', permissions: [], tenant_id: 'tenant-a' }
  const WHY = 'removing fleet-viewer now the rotation has ended'

  async function openRevoke() {
    await ready()
    fireEvent.click(screen.getByTestId('account-row'))
    await waitFor(() => expect(screen.getByTestId('chip-revoke-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('chip-revoke-btn'))
    fireEvent.change(screen.getByTestId('revoke-role-justification-input'), { target: { value: WHY } })
  }

  it('does not send the flag unless checked', async () => {
    const sent = route({ subjectRoles: [role] })
    await openRevoke()
    await click('revoke-role-confirm-btn')
    await waitFor(() => expect(writes(sent)).toHaveLength(1))
    expect(writes(sent)[0]!.url).toBe('/api/v1/rbac/subjects/acc-1/roles/role-1')
  })

  it('sends ?revoke_set_up=true when checked and shows the incomplete warning', async () => {
    const sent = route({
      subjectRoles: [role],
      answer: (m, u) =>
        m === 'DELETE' && u.includes('/rbac/subjects/')
          ? json(200, {
              data: { revoked: true, revoked_set_up: ['trg-1'], revoke_failed: ['trg-9'], revoke_incomplete: true },
            })
          : undefined,
    })
    await openRevoke()
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click('revoke-role-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-incomplete')).toBeInTheDocument())
    expect(writes(sent)[0]!.url).toBe('/api/v1/rbac/subjects/acc-1/roles/role-1?revoke_set_up=true')
    expect(screen.getByTestId('set-up-result-summary')).toHaveTextContent('Revoked 1 schedule and trigger: trg-1.')
    expect(screen.getByTestId('set-up-incomplete')).toHaveTextContent('trg-9 could not be revoked')
  })
})

describe('the choice on delete', () => {
  it('does not send the flag unless checked', async () => {
    const sent = route({})
    await ready()
    await click('account-delete-btn')
    expect(screen.getByTestId('set-up-choice-checkbox')).not.toBeChecked()
    await click('delete-confirm-btn')
    await waitFor(() => expect(writes(sent)).toHaveLength(1))
    expect(writes(sent)[0]!.url).toBe('/api/v1/accounts/alice')
  })

  it('shows, with a failed delete, whether the publications were revoked', async () => {
    route({
      answer: (m) =>
        m === 'DELETE'
          ? json(500, {
              error: {
                code: 'SESSION_REVOKE_FAILED',
                message: 'One or more session revocations failed; account is disabled but not deleted',
                details: { publications_revoked: true, revoke_incomplete: true },
              },
            })
          : undefined,
    })
    await ready()
    await click('account-delete-btn')
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click('delete-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('delete-error')).toBeInTheDocument())
    expect(screen.getByTestId('delete-error')).toHaveTextContent('account is disabled but not deleted')
    expect(screen.getByTestId('delete-error-publications')).toHaveTextContent(
      'The workflow versions this person published were revoked before the delete stopped.',
    )
  })

  it('says nothing of publications when a failed delete does not', async () => {
    route({
      answer: (m) =>
        m === 'DELETE' ? json(500, { error: { code: 'ACCOUNT_DELETE_FAILED', message: 'The account could not be deleted' } }) : undefined,
    })
    await ready()
    await click('account-delete-btn')
    await click('delete-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('delete-error')).toBeInTheDocument())
    expect(screen.queryByTestId('delete-error-publications')).toBeNull()
  })

  it('says that a deleted person\'s publications keep verifying until revoked', async () => {
    route({})
    await ready()
    await click('account-delete-btn')
    expect(screen.getByTestId('set-up-choice-delete-note')).toHaveTextContent(
      'the workflow versions this person published keep verifying after the delete',
    )
    expect(screen.getByTestId('set-up-choice-delete-note')).toHaveTextContent('Deleted accounts')
    expect(screen.getByTestId('set-up-choice')).not.toHaveTextContent('stops every workflow version this person published from verifying')
  })

  it('sends ?revoke_set_up=true when checked', async () => {
    const sent = route({
      answer: (m) =>
        m === 'DELETE'
          ? json(200, { data: { username: 'alice', deleted: true, revoked_set_up: ['trg-1'], publications_revoked: true } })
          : undefined,
    })
    await ready()
    await click('account-delete-btn')
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click('delete-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-result-summary')).toBeInTheDocument())
    expect(writes(sent)[0]!.url).toBe('/api/v1/accounts/alice?revoke_set_up=true')
  })
})

describe('an incomplete revocation', () => {
  it('names the failed ones and Retry revoke calls the standalone route', async () => {
    let retried = false
    const sent = route({
      answer: (m, u) => {
        if (m === 'PUT') {
          return json(200, {
            data: { ...ACCOUNT, disabled: true, revoked_set_up: ['trg-1'], revoke_failed: ['trg-2'], revoke_incomplete: true },
          })
        }
        if (m === 'POST' && u === '/api/v1/accounts/alice/revoke-set-up') {
          retried = true
          return json(200, { data: { username: 'alice', revoked_set_up: ['trg-2'], publications_revoked: true } })
        }
        return undefined
      },
    })
    await ready()
    await click('account-toggle-disable-btn')
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click('disable-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-incomplete')).toBeInTheDocument())
    expect(screen.getByTestId('set-up-incomplete')).toHaveTextContent('trg-2 could not be revoked')
    await click('set-up-retry-btn')
    await waitFor(() => expect(screen.queryByTestId('set-up-incomplete')).toBeNull())
    expect(retried).toBe(true)
    expect(writes(sent).some((s) => s.method === 'POST' && s.url.endsWith('/revoke-set-up'))).toBe(true)
    expect(screen.getByTestId('set-up-result-summary')).toHaveTextContent('Revoked 1 schedule and trigger: trg-2.')
  })

  it('says when the workflow publications were not revoked, and the retry revokes them', async () => {
    route({
      answer: (m, u) => {
        if (m === 'PUT') {
          return json(200, {
            data: { ...ACCOUNT, disabled: true, revoked_set_up: ['trg-1'], publications_revoked: false, revoke_incomplete: true },
          })
        }
        if (m === 'POST' && u === '/api/v1/accounts/alice/revoke-set-up') {
          return json(200, { data: { username: 'alice', revoked_set_up: [], publications_revoked: true } })
        }
        return undefined
      },
    })
    await ready()
    await click('account-toggle-disable-btn')
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click('disable-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-incomplete')).toBeInTheDocument())
    expect(screen.getByTestId('set-up-result-summary')).toHaveTextContent('Revoked 1 schedule and trigger: trg-1.')
    expect(screen.getByTestId('set-up-result-summary')).not.toHaveTextContent('workflow versions')
    expect(screen.getByTestId('set-up-publications-not-revoked')).toHaveTextContent(
      'The workflow versions this person published were not revoked.',
    )
    await click('set-up-retry-btn')
    await waitFor(() => expect(screen.queryByTestId('set-up-incomplete')).toBeNull())
    expect(screen.getByTestId('set-up-result-summary')).toHaveTextContent('Revoked the workflow versions this person published.')
  })

  it('warns when the controller does not say whether the workflow publications were revoked', async () => {
    route({
      answer: (m) =>
        m === 'PUT' ? json(200, { data: { ...ACCOUNT, disabled: true, revoked_set_up: ['trg-1'] } }) : undefined,
    })
    await ready()
    await click('account-toggle-disable-btn')
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click('disable-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-incomplete')).toBeInTheDocument())
    expect(screen.getByTestId('set-up-result-summary')).not.toHaveTextContent('workflow versions')
    expect(screen.getByTestId('set-up-publications-unknown')).toHaveTextContent(
      'did not say whether the workflow versions this person published were revoked',
    )
    expect(screen.queryByTestId('set-up-publications-not-revoked')).toBeNull()
  })

  it('shows the error when the retry itself fails', async () => {
    route({
      answer: (m) => {
        if (m === 'PUT') return json(200, { data: { ...ACCOUNT, revoke_failed: ['trg-2'], revoke_incomplete: true } })
        if (m === 'POST') return json(500, { error: { message: 'store down' } })
        return undefined
      },
    })
    await ready()
    await click('account-toggle-disable-btn')
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click('disable-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-retry-btn')).toBeInTheDocument())
    await click('set-up-retry-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-retry-error')).toHaveTextContent('store down'))
    expect(screen.getByTestId('set-up-retry-btn')).toBeInTheDocument()
  })
})

describe('the standalone action', () => {
  it('lists what is covered, confirms, and calls the standalone route', async () => {
    const sent = route({
      setUp: () => json(200, { data: { username: 'alice', set_up: [ITEM] } }),
      answer: (m, u) =>
        m === 'POST' && u === '/api/v1/accounts/alice/revoke-set-up'
          ? json(200, { data: { username: 'alice', revoked_set_up: ['trg-1'], publications_revoked: true } })
          : undefined,
    })
    await ready()
    await click('account-revoke-set-up-btn')
    expect(screen.getByTestId('revoke-set-up-overlay')).toHaveTextContent('every workflow version they published')
    expect(screen.getByTestId('revoke-set-up-overlay')).toHaveTextContent(
      'in every tenant, and every workflow version they published; the list below names only those in tenants you can see',
    )
    expect(await screen.findByTestId('set-up-item')).toHaveTextContent('nightly-report')
    expect(writes(sent)).toHaveLength(0)
    await click('revoke-set-up-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-result-summary')).toBeInTheDocument())
    expect(writes(sent)).toHaveLength(1)
    expect(writes(sent)[0]).toMatchObject({ method: 'POST', url: '/api/v1/accounts/alice/revoke-set-up' })
    expect(screen.getByTestId('set-up-result-summary')).toHaveTextContent(
      'Revoked 1 schedule and trigger: trg-1. Revoked the workflow versions this person published.',
    )
    expect(screen.queryByTestId('revoke-set-up-overlay')).toBeNull()
  })

  it('cancel sends nothing', async () => {
    const sent = route({})
    await ready()
    await click('account-revoke-set-up-btn')
    fireEvent.click(screen.getByText('Cancel'))
    expect(writes(sent)).toHaveLength(0)
    expect(screen.queryByTestId('revoke-set-up-overlay')).toBeNull()
  })

  it('keeps the dialog open and says why when the controller refuses', async () => {
    route({
      answer: (m) =>
        m === 'POST' ? json(403, { error: { code: 'FORBIDDEN', message: 'permission denied' } }) : undefined,
    })
    await ready()
    await click('account-revoke-set-up-btn')
    await click('revoke-set-up-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('revoke-set-up-error')).toHaveTextContent('permission denied'))
    expect(screen.getByTestId('revoke-set-up-overlay')).toBeInTheDocument()
  })
})

describe('an answer that does not confirm the revocation', () => {
  it.each([
    ['an empty object on a disable', 'PUT', () => json(200, { data: ACCOUNT })],
    ['a body that is not JSON on a delete', 'DELETE', () => new Response('not json', { status: 200 })],
  ])('says so instead of "Revoked 0" for %s', async (_name, method, answer) => {
    route({ answer: (m) => (m === method ? answer() : undefined) })
    await ready()
    await click(method === 'PUT' ? 'account-toggle-disable-btn' : 'account-delete-btn')
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click(method === 'PUT' ? 'disable-confirm-btn' : 'delete-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-incomplete')).toBeInTheDocument())
    expect(screen.getByTestId('set-up-result-summary')).toHaveTextContent('The controller did not confirm the revocation.')
    expect(screen.getByTestId('set-up-result-summary')).not.toHaveTextContent('Revoked 0')
    expect(screen.getByTestId('set-up-retry-btn')).toBeInTheDocument()
  })
})

describe('after a delete', () => {
  it('retries an incomplete revocation through the deleted-account record and says what happens until then', async () => {
    const sent = route({
      answer: (m, url) => {
        if (m === 'DELETE') {
          return json(200, { data: { username: 'alice', deleted: true, revoked_set_up: [], revoke_failed: ['trg-2'], revoke_incomplete: true } })
        }
        if (m === 'POST' && url === '/api/v1/deleted-accounts/acc-1/revoke-set-up') {
          return json(200, { data: { id: 'acc-1', username: 'alice', revoked_set_up: ['trg-2'], publications_revoked: true } })
        }
        return undefined
      },
    })
    await ready()
    await click('account-delete-btn')
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click('delete-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-incomplete')).toBeInTheDocument())
    expect(screen.getByTestId('set-up-incomplete')).toHaveTextContent('trg-2 could not be revoked')
    expect(screen.getByTestId('set-up-deleted-note')).toHaveTextContent(
      'Until the revoke is retried, the triggers that were not revoked keep running, except one outside the root tenant whose owner was root-bound (root-scope or in the root tenant): it is refused as owner_deleted fire after fire and stopped once it has been refused for at least five minutes.',
    )
    await click('set-up-retry-btn')
    await waitFor(() => expect(screen.queryByTestId('set-up-incomplete')).toBeNull())
    expect(screen.getByTestId('set-up-result-summary')).toHaveTextContent('alice: Revoked 1 schedule and trigger: trg-2.')
    expect(writes(sent).map((w) => `${w.method} ${w.url}`)).toEqual([
      'DELETE /api/v1/accounts/alice?revoke_set_up=true',
      'POST /api/v1/deleted-accounts/acc-1/revoke-set-up',
    ])
  })
})

describe('the notice', () => {
  it('stays when a later change brings no result, and goes on Dismiss', async () => {
    let n = 0
    route({
      answer: (m) => {
        if (m === 'PUT') {
          n += 1
          return n === 1
            ? json(200, { data: { ...ACCOUNT, revoked_set_up: [], revoke_failed: ['trg-2'], revoke_incomplete: true } })
            : json(200, { data: ACCOUNT })
        }
        return undefined
      },
    })
    await ready()
    await click('account-toggle-disable-btn')
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click('disable-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-incomplete')).toBeInTheDocument())
    // A second disable without the choice returns no revocation result.
    await click('account-toggle-disable-btn')
    await click('disable-confirm-btn')
    await waitFor(() => expect(n).toBe(2))
    expect(screen.getByTestId('set-up-incomplete')).toBeInTheDocument()
    await click('set-up-dismiss-btn')
    expect(screen.queryByTestId('set-up-result')).toBeNull()
  })
})

describe('announcements', () => {
  it('marks the summary as status and the incomplete and list-failed paragraphs as alerts', async () => {
    route({
      setUp: () => json(500, { error: { message: 'down' } }),
      answer: (m) =>
        m === 'PUT' ? json(200, { data: { ...ACCOUNT, revoked_set_up: [], revoke_failed: ['t'], revoke_incomplete: true } }) : undefined,
    })
    await ready()
    await click('account-toggle-disable-btn')
    expect((await screen.findByTestId('set-up-list-error')).getAttribute('role')).toBe('alert')
    fireEvent.click(screen.getByTestId('set-up-choice-checkbox'))
    await click('disable-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('set-up-incomplete')).toBeInTheDocument())
    expect(screen.getByTestId('set-up-incomplete').getAttribute('role')).toBe('alert')
    expect(screen.getByTestId('set-up-result-summary').getAttribute('role')).toBe('status')
  })
})
