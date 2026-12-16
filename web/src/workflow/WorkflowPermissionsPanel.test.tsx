// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * WorkflowPermissionsPanel test suite (Epic #6900): the list of the drawer's
 * workflow version — state, items, content hash, the exact PUT body, the 409
 * reload offer, and a shared-down version shown read-only.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import WorkflowPermissionsPanel from './WorkflowPermissionsPanel.tsx'
import { parseWorkflowVersionPermissions } from './workflowPermissions.ts'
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

function perms(overrides: Record<string, unknown> = {}) {
  return {
    workflow_id: 'promote-hv-role',
    version: '1.0.0',
    state: 'received',
    items: [],
    basic_set: [],
    effective: [],
    revision: 2,
    approval_hash: 'approval-A',
    content_hash: 'content-A',
    editable: true,
    ...overrides,
  }
}

function ok(data: unknown) {
  return new Response(JSON.stringify({ success: true, data }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
}

function fail(status: number, code: string, message: string) {
  return new Response(JSON.stringify({ error: { code, message } }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function renderPanel(readOnly = false, origin = '') {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <WorkflowPermissionsPanel
          workflowName="promote-hv-role"
          version="1.0.0"
          target={origin ? { origin } : {}}
          readOnly={readOnly}
        />
      </AuthProvider>
    </MemoryRouter>,
  )
}

function permCalls(method: string) {
  return fetchMock.mock.calls.filter(
    ([u, i]) => String(u).includes('/permissions') && (i?.method ?? 'GET') === method,
  )
}

describe('parseWorkflowVersionPermissions', () => {
  it('needs the workflow id and the content hash', () => {
    expect(parseWorkflowVersionPermissions(perms())).toMatchObject({ content_hash: 'content-A' })
    expect(parseWorkflowVersionPermissions(perms({ content_hash: undefined }))).toBeNull()
    expect(parseWorkflowVersionPermissions(perms({ workflow_id: 3 }))).toBeNull()
    expect(parseWorkflowVersionPermissions(perms({ state: 'weird' }))).toBeNull()
    expect(parseWorkflowVersionPermissions(perms({ editable: 'yes' }))).toBeNull()
    expect(parseWorkflowVersionPermissions(perms({ editable: undefined }))?.editable).toBe(false)
  })
})

describe('WorkflowPermissionsPanel', () => {
  it('loads the version and shows a received list with its content hash and the step rules', async () => {
    fetchMock.mockResolvedValue(ok(perms()))
    renderPanel()
    await waitFor(() => expect(screen.getByTestId('permissions-state')).toHaveTextContent('received'))
    expect(String(permCalls('GET')[0]![0])).toBe(
      '/api/v1/workflows/promote-hv-role/versions/1.0.0/permissions',
    )
    expect(screen.getByTestId('permissions-content-hash')).toHaveTextContent('content-A')
    expect(screen.getByTestId('permissions-items')).toHaveTextContent('None')
    const rules = screen.getByTestId('permissions-step-rules')
    expect(rules).toHaveTextContent('set_ha_role: steward:write-config')
    expect(rules).toHaveTextContent('move_resource_to_cluster: steward:write-config and cluster:write-policy')
    expect(rules).toHaveTextContent('task: workflow:run-module')
    expect(rules).toHaveTextContent('http, api, webhook: workflow:call-external')
    expect(rules).toHaveTextContent('notify: workflow:notify')
    expect(rules).toHaveTextContent('approval: workflow:create-approval')
    expect(screen.queryByTestId('permissions-version')).toBeNull()
  })

  it('save sends items, approval_hash and revision of the read', async () => {
    fetchMock.mockResolvedValueOnce(ok(perms()))
    renderPanel()
    await waitFor(() => screen.getByTestId('permissions-items-input'))
    fetchMock.mockResolvedValueOnce(
      ok(perms({ state: 'edited', items: ['steward:write-config'], effective: ['steward:write-config'], revision: 3, set_by: '<b>admin</b>' })),
    )
    fireEvent.change(screen.getByTestId('permissions-items-input'), {
      target: { value: 'steward:write-config\n' },
    })
    fireEvent.click(screen.getByTestId('permissions-save-btn'))
    await waitFor(() => expect(screen.getByTestId('permissions-saved')).toBeInTheDocument())
    const put = permCalls('PUT')[0]!
    expect(String(put[0])).toBe('/api/v1/workflows/promote-hv-role/versions/1.0.0/permissions')
    expect(JSON.parse(String(put[1]?.body))).toEqual({
      items: ['steward:write-config'],
      approval_hash: 'approval-A',
      revision: 2,
    })
    expect(screen.getByTestId('permissions-state')).toHaveTextContent('edited')
    expect(screen.getByTestId('permissions-set-by')).toHaveTextContent('Set by <b>admin</b>')
  })

  it('409 (the version changed) offers a reload', async () => {
    fetchMock.mockResolvedValueOnce(ok(perms()))
    renderPanel()
    await waitFor(() => screen.getByTestId('permissions-items-input'))
    fetchMock.mockResolvedValueOnce(fail(409, 'VERSION_CHANGED', 'The workflow version changed; read it again'))
    fireEvent.click(screen.getByTestId('permissions-save-btn'))
    await waitFor(() =>
      expect(screen.getByTestId('permissions-error')).toHaveTextContent('The workflow version changed'),
    )
    fetchMock.mockResolvedValueOnce(ok(perms({ content_hash: 'content-B', approval_hash: 'approval-B' })))
    fireEvent.click(screen.getByTestId('permissions-reload-btn'))
    await waitFor(() => expect(screen.getByTestId('permissions-content-hash')).toHaveTextContent('content-B'))
  })

  it('a shared-down version reads its owner list with ?origin= and offers no editor', async () => {
    fetchMock.mockResolvedValue(
      ok(perms({ state: 'edited', items: ['workflow:execute'], editable: false })),
    )
    renderPanel(true, 'msp-a')
    await waitFor(() => expect(screen.getByTestId('permissions-state')).toHaveTextContent('edited'))
    expect(String(permCalls('GET')[0]![0])).toBe(
      '/api/v1/workflows/promote-hv-role/versions/1.0.0/permissions?origin=msp-a',
    )
    expect(screen.getByTestId('permissions-items')).toHaveTextContent('workflow:execute')
    expect(screen.queryByTestId('permissions-items-input')).toBeNull()
    expect(screen.queryByTestId('permissions-save-btn')).toBeNull()
  })

  it('a caller the controller says may not edit gets a read-only view', async () => {
    fetchMock.mockResolvedValue(ok(perms({ editable: false })))
    renderPanel()
    await waitFor(() => expect(screen.getByTestId('permissions-state')).toHaveTextContent('received'))
    expect(screen.queryByTestId('permissions-items-input')).toBeNull()
    expect(screen.queryByTestId('permissions-save-btn')).toBeNull()
  })

  it('the PUT carries the same origin as the GET', async () => {
    fetchMock.mockResolvedValueOnce(ok(perms()))
    renderPanel(false, 'msp-a')
    await waitFor(() => screen.getByTestId('permissions-items-input'))
    fetchMock.mockResolvedValueOnce(ok(perms({ state: 'edited', revision: 3 })))
    fireEvent.click(screen.getByTestId('permissions-save-btn'))
    await waitFor(() => expect(screen.getByTestId('permissions-saved')).toBeInTheDocument())
    expect(String(permCalls('PUT')[0]![0])).toBe(
      '/api/v1/workflows/promote-hv-role/versions/1.0.0/permissions?origin=msp-a',
    )
  })
})
