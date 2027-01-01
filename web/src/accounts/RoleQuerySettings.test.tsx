// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The query set and question limit of a role on the roles page (Issue #6542).
 * Real AuthProvider, apiFetch and StepUpModal; only the network edge and the
 * authenticator are stubbed.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import { cancelTap, data, refused, serveConsole, tap, type ConsoleServer } from '../test/consoleServer.ts'
import RolesView from './RolesView.tsx'

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
  sessionStorage.clear()
})

const role = {
  id: 'role-1', name: 'desk', description: '', permissions: [], tenant_id: 'acme-corp',
  query_set_id: 'minimal-technician', query_limit: 60,
}
const sets = [
  { id: 'minimal-technician', name: 'minimal-technician', read_only: true },
  { id: 'set-1', tenant_id: 'acme-corp', name: 'helpdesk' },
]
const why = 'helpdesk rollout'

function show(server: Partial<ConsoleServer> = {}, listed: object = role) {
  const writes = serveConsole({
    read: (url) => data(url === '/api/v1/rbac/query-sets' ? sets : url === '/api/v1/rbac/roles' ? [listed] : []),
    ...server,
  })
  render(
    <MemoryRouter>
      <AuthProvider>
        <RolesView />
      </AuthProvider>
    </MemoryRouter>,
  )
  return writes
}

async function expand() {
  fireEvent.click(await screen.findByTestId('role-row'))
}

const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
const save = () => fireEvent.click(screen.getByRole('button', { name: 'Save' }))

/** Waits until the account read of the open row has ended. */
async function accountRead() {
  await waitFor(() =>
    expect(vi.mocked(fetch).mock.calls.map((call) => String(call[0]))).toContain('/api/v1/accounts/sam'),
  )
  await waitFor(() => expect(screen.queryByText('Reading your permissions…')).not.toBeInTheDocument())
}

async function start(name: string) {
  const button = await screen.findByRole('button', { name })
  button.focus()
  fireEvent.click(button)
  return button
}

describe('RolesView query set and question limit', () => {
  it('shows the set by name and the limit of each role', async () => {
    show({}, { ...role, query_set_id: 'set-1', query_limit: 120 })
    const row = await screen.findByTestId('role-row')
    await waitFor(() => expect(row).toHaveTextContent('helpdesk'))
    expect(row).toHaveTextContent('120')
  })

  it('changes the set with the justification after the tap', async () => {
    const writes = show({ write: () => data({ id: 'role-1', query_set_id: 'set-1' }) })
    await expand()
    const button = await start('Change query set')
    expect(screen.getByLabelText('Query set')).toHaveFocus()
    type('Query set', 'set-1')
    save()
    expect(screen.getByRole('alert')).toHaveTextContent('Justification is required')
    type('Justification', why)
    save()
    await tap()
    expect(await screen.findByText('Query set changed.')).toBeInTheDocument()
    expect(writes).toEqual([
      { url: '/api/v1/rbac/roles/role-1/query-set', method: 'PUT', justification: why, body: { query_set_id: 'set-1' } },
    ])
    expect(screen.getByTestId('role-row')).toHaveTextContent('helpdesk')
    expect(button).toHaveFocus()
  })

  it('changes the limit, within 1 to 6000', async () => {
    const writes = show({ write: () => data({ id: 'role-1', query_limit: 120 }) })
    await expand()
    await start('Change question limit')
    type('Justification', why)
    for (const bad of ['0', '6001', '1.5']) {
      type(/Questions per minute/, bad)
      save()
      expect(screen.getByRole('alert')).toHaveTextContent('from 1 to 6000')
    }
    type(/Questions per minute/, '120')
    save()
    await tap()
    expect(await screen.findByText('Question limit changed.')).toBeInTheDocument()
    expect(writes[0]).toMatchObject({ url: '/api/v1/rbac/roles/role-1/query-limit', body: { query_limit: 120 } })
    expect(screen.getByTestId('role-row')).toHaveTextContent('120')
  })

  it('keeps the form and shows the message of a refusal', async () => {
    show({ write: () => refused(409, 'QUERY_LIMIT_CONFLICT', 'The query limit of the role was changed; read the role again') })
    await expand()
    await start('Change question limit')
    type(/Questions per minute/, '90')
    type('Justification', why)
    save()
    await tap()
    expect(await screen.findByRole('alert')).toHaveTextContent('read the role again')
    expect(screen.getByLabelText(/Questions per minute/)).toHaveValue(90)
  })

  it('offers no change without the permission', async () => {
    show({ account: ['rbac:list-roles'] })
    await expand()
    await accountRead()
    expect(screen.queryByRole('button', { name: /Change query/ })).not.toBeInTheDocument()
  })

  it.each([
    ['a default tenant role', { id: 'acme-corp.tenant.viewer' }, true],
    ['a system role', { id: 'system.admin', tenant_id: '' }, false],
  ])('never changes the set of %s', async (_, change, mayLimit) => {
    show({ account: ['rbac:update-role', 'rbac:other'] }, { ...role, ...change })
    await expand()
    await accountRead()
    expect(screen.queryByRole('button', { name: 'Change query set' })).not.toBeInTheDocument()
    expect(screen.queryAllByRole('button', { name: 'Change question limit' })).toHaveLength(mayLimit ? 1 : 0)
  })
})

describe('RolesView role settings in use', () => {
  const limit = () => screen.getByLabelText(/Questions per minute/)

  async function changeLimit(value: string) {
    await start('Change question limit')
    type(/Questions per minute/, value)
    type('Justification', why)
    save()
  }

  it('offers only the sets that can apply to the tenant of the role', async () => {
    const owned = (id: string, tenant: string) => ({ id, tenant_id: tenant, name: id })
    const tenant = (id: string, parent: string) => ({ id, parent_id: parent })
    show({
      read: (url) => {
        if (url === '/api/v1/tenants') {
          return data([tenant('acme-corp', 'msp'), tenant('site', 'acme-corp'), tenant('beside', 'msp')])
        }
        if (url === '/api/v1/rbac/roles') return data([role])
        return data([...sets, owned('above', 'msp'), owned('below', 'site'), owned('other', 'beside')])
      },
    })
    await expand()
    await start('Change query set')
    const offered = () => [...screen.getByLabelText<HTMLSelectElement>('Query set').options].map((o) => o.value)
    await waitFor(() => expect(offered()).toEqual(['minimal-technician', 'set-1', 'above']))
  })

  it('opens a row with a button that says whether it is open', async () => {
    show()
    const button = await screen.findByRole('button', { name: 'desk' })
    expect(button).toHaveAttribute('aria-expanded', 'false')
    fireEvent.click(button)
    expect(button).toHaveAttribute('aria-expanded', 'true')
    expect(await screen.findByRole('button', { name: 'Change query set' })).toBeInTheDocument()
  })

  it('has the other button inactive while one form saves', async () => {
    show({ untapped: true, write: () => new Promise<Response>(() => {}) })
    await expand()
    await changeLimit('90')
    expect(screen.getByRole('button', { name: 'Change query set' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Change question limit' })).toBeDisabled()
  })

  it('keeps both changes when two saves overlap', async () => {
    let release: (answer: Response) => void = () => {}
    const held = new Promise<Response>((resolve) => {
      release = resolve
    })
    show({
      untapped: true,
      read: (url) =>
        data(url === '/api/v1/rbac/roles' ? [role, { ...role, id: 'role-2', name: 'night' }] : sets),
      write: (sent) => (sent.url.includes('role-1') ? held : data({})),
    })
    fireEvent.click(await screen.findByRole('button', { name: 'desk' }))
    await changeLimit('90')
    fireEvent.click(screen.getByRole('button', { name: 'night' }))
    await changeLimit('120')
    await screen.findByText('Question limit changed.')
    await act(async () => release(data({})))
    const rows = screen.getAllByTestId('role-row')
    await waitFor(() => expect(rows[0]).toHaveTextContent('90'))
    expect(rows[1]).toHaveTextContent('120')
  })

  it.each([
    ['QUERY_LIMIT_CONFLICT', 'Change question limit', { query_limit: 300 }],
    ['VERSION_CONFLICT', 'Change query set', { query_set_id: 'set-1' }],
  ])('reads the role again after %s', async (code, name, stored) => {
    show({
      read: (url) =>
        url === '/api/v1/rbac/roles/role-1'
          ? data({ ...role, ...stored })
          : data(url === '/api/v1/rbac/query-sets' ? sets : url === '/api/v1/rbac/roles' ? [role] : []),
      write: () => refused(409, code, 'It was changed; read the role again'),
    })
    await expand()
    await start(name)
    if (name === 'Change question limit') type(/Questions per minute/, '90')
    else {
      await screen.findByRole('option', { name: /helpdesk/ })
      type('Query set', 'set-1')
    }
    type('Justification', why)
    save()
    await tap()
    expect(await screen.findByRole('alert')).toHaveTextContent('read the role again')
    const shown = 'query_limit' in stored ? '300' : 'helpdesk'
    await waitFor(() => expect(screen.getByTestId('role-row')).toHaveTextContent(shown))
  })

  it('sends nothing and asks for no tap when the value is unchanged', async () => {
    const writes = show()
    await expand()
    await start('Change question limit')
    save()
    expect(await screen.findByText('Nothing to change.')).toBeInTheDocument()
    expect(screen.queryByTestId('step-up-verify-btn')).not.toBeInTheDocument()
    expect(vi.mocked(fetch).mock.calls.filter((call) => call[1]?.method === 'PUT')).toHaveLength(0)
    expect(writes).toHaveLength(0)
  })

  it('changes nothing on a cancelled tap and returns the focus to Save', async () => {
    const writes = show()
    await expand()
    await start('Change question limit')
    type(/Questions per minute/, '90')
    type('Justification', why)
    screen.getByRole('button', { name: 'Save' }).focus()
    save()
    await cancelTap()
    expect(await screen.findByRole('alert')).toHaveTextContent('Nothing was changed')
    await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toHaveFocus())
    expect(limit()).toHaveValue(90)
    expect(screen.getByTestId('role-row')).toHaveTextContent('60')
    expect(writes).toHaveLength(0)
  })
})
