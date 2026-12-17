// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Schedule and On event from the script run panel (Epic #6900).
 *
 * Key invariants tested:
 * 1. Schedule and On event appear only for a published one-step workflow.
 * 2. Create posts POST /api/v1/triggers for that workflow at its exact version, with
 *    the run panel's selector and parameter values as the stored run inputs
 *    (targets, param_<name>) and an enabled schedule or webhook.
 * 3. A refused set-up shows the controller's reason; nothing else is sent.
 * 4. The triggers of that workflow are listed; other workflows' triggers are not.
 */
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import RunPanel from './RunPanel.tsx'
import type { ScriptMetadata } from './useScripts.ts'
import { versionTriggerBody } from '../workflow/useTriggers.ts'
import { withSessionProbe } from '../test/sessionProbe.ts'

const fetchMock = vi.fn<typeof fetch>()
const WF_ID = 'script-run.script-1'

beforeEach(() => {
  vi.stubGlobal('fetch', withSessionProbe(fetchMock))
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
})

function makeScript(): ScriptMetadata {
  return {
    id: 'script-1',
    name: 'Test Script',
    description: '',
    version: { major: 1, minor: 0, patch: 0, prerelease: '', build_meta: '' },
    author: 'a',
    tags: [],
    category: 'maintenance',
    platform: ['linux'],
    shell: 'bash',
    parameters: [
      { name: 'zone', type: 'string', required: true, description: '' },
      { name: 'note', type: 'string', required: false, description: '' },
    ],
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    idempotent: true,
  } as ScriptMetadata
}

function envelope(data: unknown, status = 200) {
  return new Response(JSON.stringify({ data, timestamp: '2026-12-01T00:00:00Z' }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function plain(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

const listed = [
  { id: 't-1', name: 'nightly', type: 'schedule', status: 'active', workflow_name: WF_ID, workflow_version: '1.0.0',
    schedule: { cron_expression: '0 2 * * *' } },
  { id: 't-2', name: 'other', type: 'schedule', status: 'active', workflow_name: 'backup', workflow_version: '2.0.0',
    schedule: { cron_expression: '0 3 * * *' } },
]

function install(state = 'published', create: () => Response = () => plain({ id: 't-new', name: 'n' }, 201)) {
  fetchMock.mockImplementation((input, init) => {
    const url = String(input)
    const method = init?.method ?? 'GET'
    if (url.endsWith('/run-workflow')) {
      return Promise.resolve(envelope({ state, workflow_id: WF_ID, workflow_version: '1.0.0', content_hash: 'h', may_publish: true }))
    }
    if (url === '/api/v1/triggers' && method === 'POST') return Promise.resolve(create())
    if (url === '/api/v1/triggers') return Promise.resolve(plain({ triggers: listed, count: listed.length }))
    return Promise.resolve(envelope({}))
  })
}

function posts() {
  return fetchMock.mock.calls.filter((c) => String(c[0]) === '/api/v1/triggers' && c[1]?.method === 'POST')
}

function renderPanel() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <RunPanel script={makeScript()} onClose={vi.fn()} />
      </AuthProvider>
    </MemoryRouter>,
  )
}

async function fillRun() {
  await waitFor(() => expect(screen.getByTestId('script-schedule-btn')).toBeInTheDocument())
  fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), { target: { value: ' tag:web ' } })
  fireEvent.change(screen.getByTestId('param-input-zone'), { target: { value: ' eu ' } })
}

describe('versionTriggerBody', () => {
  it('builds an enabled schedule or webhook of the exact version with the stored inputs', () => {
    expect(versionTriggerBody('n', WF_ID, '1.0.0', { targets: 'all' }, { kind: 'schedule', cron: '0 2 * * *', timezone: '' })).toEqual({
      name: 'n', type: 'schedule', workflow_name: WF_ID, workflow_version: '1.0.0', variables: { targets: 'all' },
      schedule: { cron_expression: '0 2 * * *', enabled: true },
    })
    expect(versionTriggerBody('n', WF_ID, '1.0.0', { targets: 'all' }, { kind: 'event', webhookPath: '/h' })).toEqual({
      name: 'n', type: 'webhook', workflow_name: WF_ID, workflow_version: '1.0.0', variables: { targets: 'all' },
      webhook: { path: '/h', enabled: true },
    })
  })
})

describe('RunPanel — Schedule and On event', () => {
  it('offers nothing until the one-step workflow is published', async () => {
    install('saved')
    renderPanel()
    await waitFor(() => expect(screen.getByTestId('run-workflow-state')).toBeInTheDocument())
    expect(screen.queryByTestId('script-schedule-btn')).not.toBeInTheDocument()
    expect(screen.queryByTestId('script-on-event-btn')).not.toBeInTheDocument()
  })

  it('creates a schedule of the published version with the run panel targets and parameters', async () => {
    install()
    renderPanel()
    await fillRun()
    fireEvent.click(screen.getByTestId('script-schedule-btn'))
    expect(screen.getByTestId('script-trigger-summary')).toHaveTextContent(`runs workflow ${WF_ID} version 1.0.0 on tag:web with zone=eu`)
    fireEvent.change(screen.getByTestId('script-trigger-name'), { target: { value: 'nightly-probe' } })
    fireEvent.change(screen.getByTestId('script-trigger-cron'), { target: { value: '0 2 * * *' } })
    fireEvent.change(screen.getByTestId('script-trigger-timezone'), { target: { value: 'Europe/Berlin' } })
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))

    await waitFor(() => expect(screen.getByTestId('script-trigger-created')).toHaveTextContent('Trigger nightly-probe created.'))
    expect(posts()).toHaveLength(1)
    expect(JSON.parse(String(posts()[0]?.[1]?.body))).toEqual({
      name: 'nightly-probe', type: 'schedule', workflow_name: WF_ID, workflow_version: '1.0.0',
      variables: { targets: 'tag:web', param_zone: 'eu' },
      schedule: { cron_expression: '0 2 * * *', timezone: 'Europe/Berlin', enabled: true },
    })
    expect(fetchMock.mock.calls.filter((c) => String(c[0]).endsWith('/execute'))).toHaveLength(0)
  })

  it('creates an event trigger on a webhook path', async () => {
    install()
    renderPanel()
    await fillRun()
    fireEvent.click(screen.getByTestId('script-on-event-btn'))
    fireEvent.change(screen.getByTestId('script-trigger-name'), { target: { value: 'on-ticket' } })
    fireEvent.change(screen.getByTestId('script-trigger-webhook-path'), { target: { value: '/hooks/on-ticket' } })
    expect(screen.getByTestId('script-trigger-webhook-note')).toHaveTextContent('no external route yet')
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    await waitFor(() => expect(posts()).toHaveLength(1))
    expect(JSON.parse(String(posts()[0]?.[1]?.body))).toEqual({
      name: 'on-ticket', type: 'webhook', workflow_name: WF_ID, workflow_version: '1.0.0',
      variables: { targets: 'tag:web', param_zone: 'eu' }, webhook: { path: '/hooks/on-ticket', enabled: true },
    })
  })

  it('refuses locally without a selector or a name, and sends nothing', async () => {
    install()
    renderPanel()
    await waitFor(() => expect(screen.getByTestId('script-schedule-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('script-schedule-btn'))
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    expect(screen.getByTestId('script-trigger-error')).toHaveTextContent('Enter the target selector first')
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), { target: { value: 'all' } })
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    expect(screen.getByTestId('script-trigger-error')).toHaveTextContent('Trigger name is required')
    fireEvent.click(screen.getByTestId('script-on-event-btn'))
    fireEvent.change(screen.getByTestId('script-trigger-name'), { target: { value: 'x' } })
    fireEvent.change(screen.getByTestId('script-trigger-webhook-path'), { target: { value: 'hooks' } })
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    expect(screen.getByTestId('script-trigger-error')).toHaveTextContent('Webhook path must start with /')
    expect(posts()).toHaveLength(0)
  })

  it('shows the controller reason of a refused set-up', async () => {
    install('published', () => plain({ error: 'invalid workflow inputs: param_x', code: 'inputs_invalid' }, 400))
    renderPanel()
    await fillRun()
    fireEvent.click(screen.getByTestId('script-schedule-btn'))
    fireEvent.change(screen.getByTestId('script-trigger-name'), { target: { value: 'p' } })
    fireEvent.change(screen.getByTestId('script-trigger-cron'), { target: { value: '0 2 * * *' } })
    fireEvent.click(screen.getByTestId('script-trigger-create-btn'))
    await waitFor(() =>
      expect(screen.getByTestId('script-trigger-error')).toHaveTextContent('The pinned version does not take these inputs.'),
    )
  })

  it('lists the triggers of the one-step workflow only', async () => {
    install()
    renderPanel()
    await waitFor(() => expect(screen.getAllByTestId('script-trigger-row')).toHaveLength(1))
    const row = screen.getByTestId('script-trigger-row')
    expect(row).toHaveTextContent('nightly')
    expect(row).toHaveTextContent('0 2 * * *')
    expect(row).toHaveTextContent('1.0.0')
    expect(screen.queryByText('other')).not.toBeInTheDocument()
  })
})
