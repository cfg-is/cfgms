// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * QuerySetsView test suite (Issue #6542). Real AuthProvider, apiFetch and
 * StepUpModal; only the network edge and the authenticator are stubbed.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import { cancelTap, data, jsonResponse, refused, serveConsole, tap, type ConsoleServer } from '../test/consoleServer.ts'
import QuerySetsView from './QuerySetsView.tsx'

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
  sessionStorage.clear()
})

const base = '/api/v1/rbac/query-sets'
const catalog = {
  kinds: [
    { name: 'uptime', description: 'Time since start.', private: false, tables: ['uptime'] },
    { name: 'command_lines', description: 'Running commands.', private: true, tables: ['processes'] },
  ],
  tables: [
    { name: 'uptime', private: false, command_lines: false },
    { name: 'processes', private: false, command_lines: true },
    { name: 'shell_history', private: true, command_lines: false },
  ],
  risky_tables: [
    { name: 'curl', risks: [{ platforms: ['linux', 'darwin'], reason: 'It sends a request from the device.' }] },
    { name: 'processes', risks: [{ platforms: ['windows'], reason: 'It can stall the device.' }] },
  ],
}

const shipped = {
  id: 'all', name: 'all', description: 'Everything.', fact_kinds: ['uptime', 'command_lines'],
  tables: ['processes', 'shell_history', 'uptime'], allow_raw: true, read_only: true,
}
const own = {
  id: 'set-1', tenant_id: 'acme-corp', name: 'helpdesk', description: 'Desk.', fact_kinds: ['uptime'],
  tables: ['uptime'], allow_raw: false, version: 3, read_only: false,
}

const reads = (sets: unknown[] = [shipped, own]) => (url: string) =>
  url === `${base}/kinds` ? data(catalog) : url === `${base}/set-1` ? data({ ...own, name: 'desk two', version: 4 }) : data(sets)

function show(server: Partial<ConsoleServer> = {}) {
  const writes = serveConsole({ read: reads(), ...server })
  render(
    <MemoryRouter>
      <AuthProvider>
        <QuerySetsView />
      </AuthProvider>
    </MemoryRouter>,
  )
  return writes
}

const click = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }))
const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
const box = (name: string, group = 'Tables') =>
  within(screen.getByRole('group', { name: group })).getByRole('checkbox', { name }) as HTMLInputElement

async function select(name: string) {
  const button = await screen.findByRole('button', { name })
  fireEvent.click(button)
  // The buttons of the detail wait for the catalogue and the permissions.
  return screen.findByRole('region', { name: `Query set ${name}` })
}

async function startNew() {
  const button = await screen.findByRole('button', { name: '+ New set' })
  await waitFor(() => expect(button).toBeEnabled())
  button.focus()
  fireEvent.click(button)
  return button
}

describe('QuerySetsView list', () => {
  it('shows loading, then each set with its owner, counts and raw flag', async () => {
    show()
    expect(screen.getByRole('status', { name: 'Loading query sets' })).toBeInTheDocument()
    const table = await screen.findByRole('table', { name: 'Query sets' })
    const rows = within(table).getAllByRole('row').slice(1).map((r) => r.textContent)
    expect(rows).toEqual(['allShipped23yes', 'helpdeskacme-corp11no'])
  })

  it('marks private kinds, private tables and tables with command lines', async () => {
    show()
    const detail = await select('all')
    await waitFor(() => expect(within(detail).getByText('command lines')).toBeInTheDocument())
    const tables = within(detail).getByRole('list', { name: 'Tables' })
    expect(within(tables).getAllByRole('listitem').map((i) => i.textContent)).toEqual([
      'processescommand lines', 'shell_historyprivate', 'uptime',
    ])
    expect(within(detail).getByRole('list', { name: 'Fact kinds' })).toHaveTextContent('command_linesprivate')
  })

  it('shows the empty state', async () => {
    show({ read: reads([]) })
    expect(await screen.findByText('No query sets')).toBeInTheDocument()
  })

  it('shows the message of a failed read and retries', async () => {
    let fail = true
    show({ read: (url) => (fail ? refused(500, 'INTERNAL_ERROR', 'Failed to list query sets') : reads()(url)) })
    expect(await screen.findByText('Failed to list query sets')).toBeInTheDocument()
    fail = false
    click('Retry')
    expect(await screen.findByRole('table', { name: 'Query sets' })).toBeInTheDocument()
  })

  it('says that the account may not read the sets', async () => {
    show({ account: [], read: () => refused(403, 'INSUFFICIENT_PERMISSIONS', 'Insufficient permissions') })
    expect(await screen.findByText('You may not read query sets')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: '+ New set' })).not.toBeInTheDocument()
  })

  it.each([
    ['lists no write permission', ['rbac:list-query-sets'], /your account cannot change/],
    ['cannot be read', null, /permissions could not be read/],
  ])('is read-only when the account %s', async (_, account, text) => {
    show({ account })
    await select('helpdesk')
    expect(await screen.findByText(text)).toBeInTheDocument()
    for (const name of ['+ New set', 'Edit', 'Delete', 'Copy to a new set']) {
      expect(screen.queryByRole('button', { name })).not.toBeInTheDocument()
    }
  })

  it('offers only what the account holds', async () => {
    show({ account: ['rbac:update-query-set'] })
    await select('helpdesk')
    expect(await screen.findByRole('button', { name: 'Edit' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: '+ New set' })).not.toBeInTheDocument()
  })

  it('has no edit and no delete for a shipped set', async () => {
    show()
    await select('all')
    expect(await screen.findByRole('button', { name: 'Copy to a new set' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument()
  })
})

describe('QuerySetsView create, copy and edit', () => {
  it('creates a set after the tap; a kind picks its tables', async () => {
    const writes = show({ write: () => data({ ...own, id: 'set-2', name: 'night' }, 201) })
    const opener = await startNew()
    expect(screen.getByLabelText('Name *')).toHaveFocus()
    type('Name *', ' night ')
    fireEvent.click(box('uptime', 'Fact kinds'))
    fireEvent.click(box('command_lines', 'Fact kinds'))
    click('Save set')
    await tap()
    expect(await screen.findByText('Saved query set night.')).toBeInTheDocument()
    expect(writes).toHaveLength(1)
    expect(writes[0]).toMatchObject({ method: 'POST', url: base })
    expect(writes[0]!.body).toEqual({
      name: 'night', description: '', fact_kinds: ['command_lines', 'uptime'],
      tables: ['processes', 'uptime'], allow_raw: false,
    })
    expect(opener).toHaveFocus()
  })

  // Two kinds need the table processes, so that one can go while the other stays.
  const shared = {
    ...catalog,
    kinds: [...catalog.kinds, { name: 'process_list', description: 'Processes.', private: false, tables: ['processes'] }],
  }
  const readsShared = (url: string) => (url === `${base}/kinds` ? data(shared) : reads()(url))
  const saved = { read: readsShared, write: () => data({ ...own, id: 'set-2', name: 'night' }, 201) }
  const kindBox = (name: string) => box(name, 'Fact kinds')

  it('removes the tables of a kind with the kind', async () => {
    const writes = show(saved)
    await startNew()
    type('Name *', 'night')
    fireEvent.click(kindBox('uptime'))
    fireEvent.click(kindBox('command_lines'))
    expect(box('processes')).toBeChecked()
    fireEvent.click(kindBox('command_lines'))
    expect(box('processes')).not.toBeChecked()
    fireEvent.click(screen.getByLabelText('Allow raw queries'))
    click('Save set')
    await tap()
    expect(await screen.findByText('Saved query set night.')).toBeInTheDocument()
    expect(writes[0]!.body).toMatchObject({ fact_kinds: ['uptime'], tables: ['uptime'], allow_raw: true })
  })

  it('keeps a table that another picked kind needs, until that kind goes too', async () => {
    show(saved)
    await startNew()
    fireEvent.click(kindBox('command_lines'))
    fireEvent.click(kindBox('process_list'))
    fireEvent.click(kindBox('command_lines'))
    expect(box('processes')).toBeChecked()
    fireEvent.click(kindBox('process_list'))
    expect(box('processes')).not.toBeChecked()
  })

  it('keeps a table that was picked by hand before the kind', async () => {
    const writes = show(saved)
    await startNew()
    type('Name *', 'night')
    fireEvent.click(box('processes'))
    fireEvent.click(kindBox('command_lines'))
    fireEvent.click(kindBox('command_lines'))
    expect(box('processes')).toBeChecked()
    click('Save set')
    await tap()
    expect(await screen.findByText('Saved query set night.')).toBeInTheDocument()
    expect(writes[0]!.body).toMatchObject({ fact_kinds: [], tables: ['processes'] })
    expect(screen.queryByRole('region', { name: 'New query set' })).not.toBeInTheDocument()
  })

  it('removes the tables of a kind that came with a copied set, and keeps the others', async () => {
    const writes = show(saved)
    await select('all')
    fireEvent.click(await screen.findByRole('button', { name: 'Copy to a new set' }))
    fireEvent.click(kindBox('command_lines'))
    click('Save set')
    await tap()
    expect(await screen.findByText('Saved query set night.')).toBeInTheDocument()
    expect(writes[0]!.body).toMatchObject({ fact_kinds: ['uptime'], tables: ['shell_history', 'uptime'] })
  })

  it('does not offer a risky table and shows its reason per platform', async () => {
    show()
    await startNew()
    const risky = screen.getByRole('region', { name: 'Risky tables' })
    expect(risky).toHaveTextContent('A set holds one of these only after a person opens it for that set.')
    expect(risky).toHaveTextContent('curllinux, darwin: It sends a request from the device.')
    expect(screen.queryByRole('checkbox', { name: 'curl' })).not.toBeInTheDocument()
    // A table that is safe on another platform can be picked, with its risk beside it.
    expect(box('processes')).toBeEnabled()
    expect(screen.getByText('risky on windows: It can stall the device.')).toBeInTheDocument()
  })

  it('filters the tables and keeps what is picked', async () => {
    show()
    await startNew()
    fireEvent.click(box('shell_history'))
    type('Filter tables', 'proc')
    expect(screen.queryByRole('checkbox', { name: 'shell_history' })).not.toBeInTheDocument()
    expect(screen.getByText('1 of 3 tables picked')).toBeInTheDocument()
    type('Filter tables', 'zzz')
    expect(screen.getByText('No table matches.')).toBeInTheDocument()
  })

  it('refuses a set without a name before anything is sent', async () => {
    const writes = show()
    await startNew()
    click('Save set')
    expect(screen.getByRole('alert')).toHaveTextContent('A name is required')
    expect(writes).toHaveLength(0)
  })

  it('copies a shipped set to a new one', async () => {
    const writes = show({ write: () => data({ ...own, id: 'set-2' }, 201) })
    await select('all')
    fireEvent.click(await screen.findByRole('button', { name: 'Copy to a new set' }))
    expect(screen.getByLabelText('Name *')).toHaveValue('Copy of all')
    click('Save set')
    await tap()
    expect(writes[0]).toMatchObject({ method: 'POST', body: { name: 'Copy of all', tables: shipped.tables, allow_raw: true } })
    expect(writes[0]!.body).not.toHaveProperty('version')
  })

  it('sends the version of an edit; a conflict keeps the typed values', async () => {
    const writes = show({ write: () => refused(409, 'VERSION_CONFLICT', 'Query set was changed; read it again') })
    await select('helpdesk')
    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }))
    type('Name *', 'typed name')
    click('Save set')
    await tap()
    expect(writes[0]).toMatchObject({ method: 'PUT', url: `${base}/set-1`, body: { name: 'typed name', version: 3 } })
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Query set was changed; read it again')
    expect(alert).toHaveTextContent('read it again. Load the set again before you save')
    expect(screen.getByLabelText('Name *')).toHaveValue('typed name')
    click(/Load the set again \(replaces/)
    await waitFor(() => expect(screen.getByLabelText('Name *')).toHaveValue('desk two'))
    // The tables of the loaded set belong to its kinds, as in a form that was just opened.
    fireEvent.click(box('uptime', 'Fact kinds'))
    expect(box('uptime')).not.toBeChecked()
    click('Save set')
    await tap()
    expect(writes[1]!.body).toMatchObject({ version: 4 })
  })

  it('keeps the form and changes nothing when the tap is cancelled', async () => {
    const writes = show()
    await startNew()
    type('Name *', 'night')
    click('Save set')
    await cancelTap()
    expect(await screen.findByRole('alert')).toHaveTextContent('Nothing was changed')
    expect(screen.getByLabelText('Name *')).toHaveValue('night')
    expect(writes).toHaveLength(0)
  })
})

describe('QuerySetsView delete', () => {
  async function startDelete() {
    await select('helpdesk')
    const button = await screen.findByRole('button', { name: 'Delete' })
    button.focus()
    fireEvent.click(button)
    return button
  }

  it('asks first; Escape cancels and returns the focus', async () => {
    const writes = show()
    const button = await startDelete()
    const dialog = screen.getByRole('dialog', { name: 'Delete query set?' })
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Cancel' })).toHaveFocus())
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(button).toHaveFocus()
    expect(writes).toHaveLength(0)
  })

  it('deletes after the confirmation and the tap', async () => {
    const writes = show({ write: () => data({ id: 'set-1', deleted: true }) })
    await startDelete()
    click('Delete set')
    await tap()
    expect(await screen.findByText('Deleted query set helpdesk.')).toBeInTheDocument()
    expect(writes[0]).toMatchObject({ method: 'DELETE', url: `${base}/set-1` })
  })

  it('shows the refusal when roles use the set', async () => {
    show({ write: () => refused(409, 'QUERY_SET_IN_USE', 'Query set is in use by 2 role(s) and 0 account(s) in your scope') })
    await startDelete()
    click('Delete set')
    await tap()
    expect(await screen.findByRole('alert')).toHaveTextContent('Query set is in use by 2 role(s) and 0 account(s) in your scope')
  })
})

describe('QuerySetsView after a change or a refusal', () => {
  const edit = async () => {
    await select('helpdesk')
    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }))
  }

  /** The sets as listed; the list is read again with what `later` returns. */
  function listing(later: () => Response | Promise<Response>) {
    let count = 0
    const read = (url: string) => {
      if (url !== base) return reads()(url)
      count += 1
      return count === 1 ? data([shipped, own]) : later()
    }
    return { read, count: () => count }
  }

  it('reads the list again after a version conflict', async () => {
    const list = listing(() => data([shipped, { ...own, name: 'theirs', version: 4 }]))
    show({ read: list.read, write: () => refused(409, 'VERSION_CONFLICT', 'Query set was changed; read it again') })
    await edit()
    click('Save set')
    await tap()
    expect(await screen.findByRole('button', { name: 'theirs' })).toBeInTheDocument()
    expect(list.count()).toBe(2)
  })

  it('reads the list again after a failed delete', async () => {
    const list = listing(() => data([shipped, { ...own, name: 'theirs' }]))
    show({ read: list.read, write: () => refused(404, 'QUERY_SET_NOT_FOUND', 'Query set not found') })
    await select('helpdesk')
    fireEvent.click(await screen.findByRole('button', { name: 'Delete' }))
    click('Delete set')
    await tap()
    expect(await screen.findByRole('button', { name: 'theirs' })).toBeInTheDocument()
  })

  it('edits the saved version while the list is still being read', async () => {
    const list = listing(() => new Promise<Response>(() => {}))
    const writes = show({ read: list.read, write: () => data({ ...own, name: 'night', version: 4 }) })
    await edit()
    type('Name *', 'night')
    click('Save set')
    await tap()
    await screen.findByText('Saved query set night.')
    click('Edit')
    expect(screen.getByLabelText('Name *')).toHaveValue('night')
    click('Save set')
    await tap()
    expect(writes[1]!.body).toMatchObject({ version: 4 })
  })

  it('does not save on Enter in the table filter', async () => {
    show()
    await startNew()
    // false: the default action, the submit of the form, is prevented.
    expect(fireEvent.keyDown(screen.getByLabelText('Filter tables'), { key: 'Enter' })).toBe(false)
  })

  it('makes New, Edit and Copy inactive while the editor is open', async () => {
    show()
    await edit()
    expect(screen.getByRole('button', { name: '+ New set' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Edit' })).toBeDisabled()
    click('all')
    expect(screen.getByRole('button', { name: 'Copy to a new set' })).toBeDisabled()
    click('Cancel')
    expect(screen.getByRole('button', { name: 'Copy to a new set' })).toBeEnabled()
    expect(screen.getByRole('button', { name: '+ New set' })).toBeEnabled()
  })

  it('says that a crossing is needed when the answer after the tap asks for one', async () => {
    show({ write: () => jsonResponse(401, { error: 'tenant_crossing_required' }) })
    await startNew()
    type('Name *', 'night')
    click('Save set')
    await tap()
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('A break-glass crossing is required to reach this tenant.')
    expect(alert).not.toHaveTextContent('cancelled')
  })

  it('moves the focus to the row of a copy', async () => {
    const copy = { ...own, id: 'set-2', name: 'Copy of all' }
    const list = listing(() => data([shipped, own, copy]))
    show({ read: list.read, write: () => data(copy, 201) })
    await select('all')
    fireEvent.click(await screen.findByRole('button', { name: 'Copy to a new set' }))
    click('Save set')
    await tap()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Copy of all' })).toHaveFocus())
  })

  it('moves the focus to New set after a delete', async () => {
    show({ write: () => data({ id: 'set-1', deleted: true }) })
    await select('helpdesk')
    fireEvent.click(await screen.findByRole('button', { name: 'Delete' }))
    click('Delete set')
    await tap()
    await screen.findByText('Deleted query set helpdesk.')
    await waitFor(() => expect(screen.getByRole('button', { name: '+ New set' })).toHaveFocus())
  })

  it('returns the focus to Save set after a cancelled tap', async () => {
    show()
    await startNew()
    type('Name *', 'night')
    screen.getByRole('button', { name: 'Save set' }).focus()
    click('Save set')
    await cancelTap()
    await screen.findByRole('alert')
    await waitFor(() => expect(screen.getByRole('button', { name: 'Save set' })).toHaveFocus())
  })

  it('deletes nothing on a cancelled tap and returns the focus to Delete', async () => {
    const writes = show()
    await select('helpdesk')
    const button = await screen.findByRole('button', { name: 'Delete' })
    button.focus()
    fireEvent.click(button)
    click('Delete set')
    await cancelTap()
    expect(await screen.findByRole('alert')).toHaveTextContent('Nothing was changed')
    await waitFor(() => expect(screen.getByRole('button', { name: 'Delete' })).toHaveFocus())
    expect(screen.getByRole('button', { name: 'helpdesk' })).toBeInTheDocument()
    expect(writes).toHaveLength(0)
  })

  it('moves the focus into the editor after Load the set again', async () => {
    show({ write: () => refused(409, 'VERSION_CONFLICT', 'Query set was changed; read it again') })
    await edit()
    click('Save set')
    await tap()
    const load = await screen.findByRole('button', { name: /Load the set again/ })
    load.focus()
    fireEvent.click(load)
    await waitFor(() => expect(screen.getByLabelText('Name *')).toHaveFocus())
  })

  it('describes each checkbox with its marks, its need and its risk', async () => {
    show()
    await startNew()
    expect(box('command_lines', 'Fact kinds')).toHaveAccessibleDescription('private')
    expect(box('shell_history')).toHaveAccessibleDescription('private')
    fireEvent.click(box('command_lines', 'Fact kinds'))
    expect(box('processes')).toHaveAccessibleDescription(
      'command lines needed by command_lines risky on windows: It can stall the device.',
    )
    expect(box('uptime')).not.toHaveAttribute('aria-describedby')
  })

  it('says what the raw query switch does', async () => {
    show()
    await startNew()
    expect(
      screen.getByText(
        'An account that has this set as its own, or through a role when it has no own set, may write raw queries over the tables of the set.',
      ),
    ).toBeInTheDocument()
  })

  it('offers only a copy of a set of a tenant above', async () => {
    show({ read: reads([{ ...own, tenant_id: 'msp', read_only: true }]) })
    await select('helpdesk')
    expect(await screen.findByRole('button', { name: 'Copy to a new set' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument()
  })

  it('has no New set when the list is refused to a root-scope account', async () => {
    show({ read: () => refused(403, 'INSUFFICIENT_PERMISSIONS', 'Insufficient permissions') })
    expect(await screen.findByText('You may not read query sets')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: '+ New set' })).not.toBeInTheDocument()
  })
})
