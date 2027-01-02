// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The own query set of an account in the expanded account row (Issue #6542).
 * Real AuthProvider, apiFetch and StepUpModal; only the network edge and the
 * authenticator are stubbed.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import { cancelTap, data, refused, serveConsole, tap, type ConsoleServer } from '../test/consoleServer.ts'
import OwnQuerySet from './OwnQuerySet.tsx'

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
  sessionStorage.clear()
})

const path = '/api/v1/rbac/subjects/acc-1/query-set'
const sets = [
  { id: 'minimal-technician', name: 'minimal-technician', read_only: true },
  { id: 'set-1', tenant_id: 'acme-corp', name: 'helpdesk' },
]
const why = 'helpdesk rollout'
const none = 'No own set: the sets of the roles count'
const alone = 'counts alone, in place of the sets of the roles'

const answers = (own: () => Response) => (url: string) =>
  url === path ? own() : data(url === '/api/v1/rbac/query-sets' ? sets : [])
const holding = (id: string) => answers(() => data({ id: 'acc-1', query_set_id: id }))

function show(server: Partial<ConsoleServer> = {}) {
  const writes = serveConsole({ read: holding(''), ...server })
  render(
    <MemoryRouter>
      <AuthProvider>
        <OwnQuerySet accountId="acc-1" tenantId="acme-corp" />
      </AuthProvider>
    </MemoryRouter>,
  )
  return writes
}

const section = () => screen.getByTestId('own-query-set')
const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } })
const save = () => fireEvent.click(screen.getByRole('button', { name: 'Save' }))

async function start() {
  const button = await screen.findByRole('button', { name: 'Change own query set' })
  button.focus()
  fireEvent.click(button)
  await screen.findByRole('option', { name: /helpdesk/ })
  return button
}

const reads = () => vi.mocked(fetch).mock.calls.map((call) => String(call[0]))

describe('OwnQuerySet', () => {
  it('says that the sets of the roles count without an own set', async () => {
    show()
    await waitFor(() => expect(section()).toHaveTextContent(none))
    expect(section()).not.toHaveTextContent(alone)
  })

  it('names the own set and says that it counts alone', async () => {
    show({ read: holding('set-1') })
    await waitFor(() => expect(section()).toHaveTextContent('helpdesk'))
    expect(section()).toHaveTextContent(alone)
  })

  it('sets the own set with the justification after the tap', async () => {
    const writes = show({ write: () => data({ id: 'acc-1', query_set_id: 'set-1' }) })
    const button = await start()
    expect(screen.getByLabelText('Own query set')).toHaveFocus()
    type('Own query set', 'set-1')
    save()
    expect(screen.getByRole('alert')).toHaveTextContent('Justification is required')
    type('Justification', why)
    save()
    await tap()
    expect(await screen.findByText('Own query set changed.')).toBeInTheDocument()
    expect(writes).toEqual([{ url: path, method: 'PUT', justification: why, body: { query_set_id: 'set-1' } }])
    expect(section()).toHaveTextContent('helpdesk')
    expect(section()).toHaveTextContent(alone)
    expect(button).toHaveFocus()
  })

  it('removes the own set', async () => {
    const writes = show({ read: holding('set-1'), write: () => data({ id: 'acc-1', query_set_id: '' }) })
    await start()
    type('Own query set', '')
    type('Justification', why)
    save()
    await tap()
    expect(await screen.findByText('Own query set removed.')).toBeInTheDocument()
    expect(writes[0]).toMatchObject({ body: { query_set_id: '' } })
    expect(section()).toHaveTextContent(none)
  })

  it('sends nothing when the value is unchanged', async () => {
    const writes = show()
    await start()
    save()
    expect(await screen.findByText('Nothing to change.')).toBeInTheDocument()
    expect(writes).toHaveLength(0)
    expect(screen.queryByTestId('step-up-verify-btn')).not.toBeInTheDocument()
  })

  it('shows the refusal of a change and keeps what was chosen', async () => {
    show({ write: () => refused(400, 'INVALID_QUERY_SET', 'The account may not have this query set') })
    await start()
    type('Own query set', 'set-1')
    type('Justification', why)
    save()
    await tap()
    expect(await screen.findByRole('alert')).toHaveTextContent('The account may not have this query set')
    expect(screen.getByLabelText('Own query set')).toHaveValue('set-1')
    expect(section()).toHaveTextContent(none)
  })

  it('says to read the value again after a conflict, and reads it', async () => {
    let stored = ''
    show({
      read: answers(() => data({ id: 'acc-1', query_set_id: stored })),
      write: () => {
        stored = 'minimal-technician'
        return refused(409, 'VERSION_CONFLICT', 'The query set of the account was changed; read it again')
      },
    })
    await start()
    type('Own query set', 'set-1')
    type('Justification', why)
    save()
    await tap()
    expect(await screen.findByRole('alert')).toHaveTextContent('read it again')
    await waitFor(() => expect(section()).toHaveTextContent('minimal-technician'))
  })

  it('changes nothing on a cancelled tap and returns the focus to Save', async () => {
    const writes = show()
    await start()
    type('Own query set', 'set-1')
    type('Justification', why)
    screen.getByRole('button', { name: 'Save' }).focus()
    save()
    await cancelTap()
    expect(await screen.findByRole('alert')).toHaveTextContent('Nothing was changed')
    await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toHaveFocus())
    expect(writes).toHaveLength(0)
  })

  it('offers no change without the permission', async () => {
    show({ account: ['rbac:list-subject-roles'] })
    await waitFor(() => expect(section()).toHaveTextContent(none))
    await waitFor(() => expect(reads()).toContain('/api/v1/accounts/sam'))
    expect(screen.queryByRole('button', { name: 'Change own query set' })).not.toBeInTheDocument()
  })

  it('offers no change with rbac:assign-role alone', async () => {
    show({ account: ['rbac:list-subject-roles', 'rbac:assign-role'] })
    await waitFor(() => expect(section()).toHaveTextContent(none))
    await waitFor(() => expect(reads()).toContain('/api/v1/accounts/sam'))
    expect(screen.queryByRole('button', { name: 'Change own query set' })).not.toBeInTheDocument()
  })

  it('offers the change with rbac:update-role', async () => {
    show({ account: ['rbac:list-subject-roles', 'rbac:update-role'] })
    expect(await screen.findByRole('button', { name: 'Change own query set' })).toBeInTheDocument()
  })

  it.each([
    [403, 'INSUFFICIENT_PERMISSIONS'],
    [404, ''],
  ])('shows nothing when the read answers %i', async (status, code) => {
    show({ read: answers(() => refused(status, code, 'refused')) })
    await waitFor(() => expect(reads()).toContain(path))
    await waitFor(() => expect(screen.queryByTestId('own-query-set')).not.toBeInTheDocument())
  })

  it('shows another read failure and reads again on Retry', async () => {
    let failing = true
    show({
      read: answers(() =>
        failing ? refused(500, 'INTERNAL_ERROR', 'Failed to read') : data({ id: 'acc-1', query_set_id: '' }),
      ),
    })
    expect(await screen.findByRole('alert')).toHaveTextContent('Failed to read')
    failing = false
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(section()).toHaveTextContent(none))
  })
})
