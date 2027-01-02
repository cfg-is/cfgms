// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Triggers page (Issue #6490): the triggers whose workflow has no row in the workflow list,
 * a library script's (workflow script-run-<id>) and a deleted workflow's, are seen and
 * managed at /workflows/triggers. The real App is rendered; only the browser's fetch is
 * replaced, by a router that keeps the triggers and answers in the shape the page reads.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import App from '../App.tsx'
import { withSessionProbe } from '../test/sessionProbe.ts'

const SCRIPT_WF = 'script-run-script-1'
const VARIABLES = { targets: 'tag:web', param_zone: 'eu' }

type Row = Record<string, unknown>

let triggers: Row[]
let sent: { method: string; url: string; body: unknown }[]
let tenantsStatus: number

function json(body: unknown, status = 200) {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function scriptTrigger(overrides: Row = {}): Row {
  return {
    id: 't-script',
    name: 'nightly-probe',
    type: 'schedule',
    status: 'active',
    workflow_name: SCRIPT_WF,
    workflow_version: '1.0.0',
    owner: 'acct-7',
    scope: { mode: 'tenants', tenants: ['client-1'] },
    authority: { kind: 'grant', grant_id: 'grant-9' },
    variables: VARIABLES,
    schedule: { cron_expression: '0 2 * * *', timezone: 'Europe/Berlin', enabled: true },
    last_fire: { at: '2026-12-30T02:00:00Z', outcome: 'started', runs: [{ tenant: 'client-1', execution_id: 'exec-1' }] },
    ...overrides,
  }
}

/* The /triggers routes over the triggers kept in this test. */
function answerTrigger(method: string, path: string, body: Row): Response {
  const [, , , , id, verb] = path.split('/')
  if (id === undefined) return json({ triggers, count: triggers.length })
  const found = triggers.find((t) => t.id === id)
  if (found === undefined) return json({ error: 'not found' }, 404)
  if (method === 'DELETE') {
    triggers = triggers.filter((t) => t !== found)
    return json(null, 204)
  }
  if (method === 'PUT') Object.assign(found, body)
  if (verb === 'enable') found.status = 'active'
  if (verb === 'disable') found.status = 'inactive'
  if (verb === 'claim') {
    Object.assign(found, {
      owner: 'acct-me', status: 'active', workflow_version: body.workflow_version, stopped: undefined, attention: [],
    })
  }
  return json(found)
}

const TENANTS = [
  { id: 'root', name: 'Root', parent_id: '', status: 'active' },
  { id: 'msp-a', name: 'MSP A', parent_id: 'root', status: 'active' },
  { id: 'client-1', name: 'Client One', parent_id: 'msp-a', status: 'active' },
]

const GRANTS = { grants: [{ id: 'grant-9', name: 'Probe', status: 'active' }] }

const api: typeof fetch = (input, init) => {
  const url = String(input)
  const path = url.split('?')[0]!
  const method = init?.method ?? 'GET'
  const body = (typeof init?.body === 'string' ? JSON.parse(init.body) : {}) as Row
  if (method !== 'GET') sent.push({ method, url, body })
  if (path.startsWith('/api/v1/triggers')) return Promise.resolve(answerTrigger(method, path, body))
  if (path === '/api/v1/workflows') return Promise.resolve(json({ workflows: [], count: 0 }))
  if (path === '/api/v1/tenants') return Promise.resolve(json({ data: tenantsStatus === 200 ? TENANTS : null }, tenantsStatus))
  if (path === '/api/v1/automation/grants') return Promise.resolve(json({ data: GRANTS }))
  return Promise.resolve(json({ data: {} }))
}

beforeEach(() => {
  triggers = [scriptTrigger()]
  sent = []
  tenantsStatus = 200
  vi.stubGlobal('fetch', withSessionProbe(vi.fn(api), { username: 'tech', tenant_id: 'msp-a', root_scope: false }))
})

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
})

function open(path = '/workflows/triggers') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  )
}

async function theRow() {
  open()
  return screen.findByTestId('trigger-row')
}

describe('Triggers page', () => {
  it('is reached from the workflow list, which has no row for a script trigger', async () => {
    open('/workflows')
    await screen.findByTestId('workflow-empty')
    fireEvent.click(screen.getByTestId('all-triggers-link'))
    expect(await screen.findByRole('heading', { level: 1, name: 'Triggers' })).toBeInTheDocument()
    expect(await screen.findByTestId('trigger-row')).toHaveTextContent(SCRIPT_WF)
    fireEvent.click(screen.getByRole('button', { name: 'Close triggers' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Workflows' })).toBeInTheDocument()
  })

  it('shows scope, owner, authority, pinned version and last fire of a script trigger', async () => {
    const row = await theRow()
    expect(within(row).getByTestId('trigger-runs-in')).toHaveTextContent('1 tenant: client-1')
    expect(within(row).getByTestId('trigger-owner')).toHaveTextContent('acct-7')
    expect(within(row).getByTestId('trigger-runs-as')).toHaveTextContent('grant grant-9')
    expect(within(row).getByTestId('trigger-version')).toHaveTextContent('1.0.0')
    expect(within(row).getByTestId('trigger-last-fire')).toHaveTextContent('client-1: exec-1')
  })

  it('lists the trigger of a deleted workflow too, sorted by name', async () => {
    triggers.push(scriptTrigger({ id: 't-gone', name: 'orphan', workflow_name: 'deleted-wf' }))
    triggers.push(scriptTrigger({ id: 't-first', name: 'a-first' }))
    open()
    const rows = await screen.findAllByTestId('trigger-row')
    expect(rows.map((r) => r.querySelector('.nm')?.textContent)).toEqual(['a-first', 'nightly-probe', 'orphan'])
    expect(rows[2]).toHaveTextContent('deleted-wf')
  })

  it('shows why a script trigger stopped, and a claim takes it over', async () => {
    triggers = [scriptTrigger({
      status: 'inactive', attention: ['stopped'],
      stopped: { reason: 'owner_access_revoked', at: '2026-12-30T03:00:00Z', by: 'admin' },
    })]
    const row = await theRow()
    expect(within(row).getByTestId('trigger-attention')).toHaveTextContent('Stopped: Revoked with its owner’s access by admin')
    fireEvent.click(within(row).getByTestId('trigger-claim-btn'))
    expect(screen.getByTestId('claim-version-input')).toHaveValue('1.0.0')
    await waitFor(() => expect(screen.getByTestId('claim-confirm-btn')).toBeEnabled())
    fireEvent.click(screen.getByTestId('claim-confirm-btn'))
    await waitFor(() => expect(screen.getByTestId('trigger-owner')).toHaveTextContent('acct-me'))
    expect(screen.queryByTestId('trigger-attention')).not.toBeInTheDocument()
    expect(sent).toEqual([
      { method: 'POST', url: '/api/v1/triggers/t-script/claim', body: { workflow_version: '1.0.0' } },
    ])
  })

  it('an edit keeps the targets and parameter values, the scope and the grant', async () => {
    const row = await theRow()
    fireEvent.click(within(row).getByTestId('trigger-edit-btn'))
    fireEvent.change(await screen.findByTestId('trigger-schedule-expression-input'), { target: { value: '0 4 * * *' } })
    await waitFor(() => expect(screen.getByTestId('trigger-grant-select')).toBeEnabled())
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(sent).toHaveLength(1))
    expect(sent[0]).toMatchObject({
      method: 'PUT',
      url: '/api/v1/triggers/t-script',
      body: {
        workflow_name: SCRIPT_WF,
        workflow_version: '1.0.0',
        variables: VARIABLES,
        scope: { mode: 'tenants', tenants: ['client-1'] },
        authority: { kind: 'grant', grant_id: 'grant-9' },
        schedule: { cron_expression: '0 4 * * *', timezone: 'Europe/Berlin', enabled: true },
      },
    })
  })

  it('disables, enables and runs a script trigger', async () => {
    await theRow()
    fireEvent.click(screen.getByRole('button', { name: 'Disable' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Enable' }))
    await screen.findByRole('button', { name: 'Disable' })
    fireEvent.click(screen.getByTestId('trigger-run-btn'))
    fireEvent.click(screen.getByTestId('trigger-run-confirm-btn'))
    expect(await screen.findByTestId('trigger-run-ok')).toHaveTextContent('Run of nightly-probe started.')
    expect(sent.map((s) => `${s.method} ${s.url}`)).toEqual([
      'POST /api/v1/triggers/t-script/disable',
      'POST /api/v1/triggers/t-script/enable',
      'POST /api/v1/triggers/t-script/execute',
    ])
  })

  it('deletes a script trigger', async () => {
    const row = await theRow()
    fireEvent.click(within(row).getByTestId('trigger-delete-btn'))
    fireEvent.click(screen.getByTestId('trigger-delete-confirm-btn'))
    expect(await screen.findByTestId('trigger-empty')).toBeInTheDocument()
    expect(sent.map((s) => `${s.method} ${s.url}`)).toEqual(['DELETE /api/v1/triggers/t-script'])
  })

  it('shows why a trigger of a deleted workflow does not run', async () => {
    const why = 'version 1.0.0 of workflow wf-gone was not found, so no run starts'
    triggers = [scriptTrigger({ workflow_name: 'wf-gone', attention: ['cannot_run'], status_reason: why })]
    const row = await theRow()
    expect(within(row).getByTestId('trigger-attention')).toHaveTextContent(`Does not run: ${why}`)
    expect(row.closest('.wf-table-scroll')).not.toBeNull()
  })

  it('says so when the tenants cannot be listed, and an edit keeps where the trigger runs', async () => {
    tenantsStatus = 500
    const row = await theRow()
    expect(await screen.findByTestId('trigger-tenants-error')).toHaveTextContent('could not be listed')
    fireEvent.click(within(row).getByTestId('trigger-edit-btn'))
    expect(await screen.findByTestId('trigger-runs-in-readonly')).toHaveTextContent('1 tenant: client-1')
    await waitFor(() => expect(screen.getByTestId('trigger-grant-select')).toHaveValue('grant-9'))
    fireEvent.change(screen.getByLabelText('Cron expression'), { target: { value: '0 4 * * *' } })
    fireEvent.click(screen.getByTestId('trigger-create-submit-btn'))
    await waitFor(() => expect(sent).toHaveLength(1))
    expect(sent[0]!.body).toMatchObject({
      scope: { mode: 'tenants', tenants: ['client-1'] },
      schedule: { cron_expression: '0 4 * * *' },
    })
  })
})
