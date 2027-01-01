// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * ScriptPrivilegePanel test suite (Issue #5447): scope parsing, binding rows,
 * and the exact PUT body. Presence-tap flows are covered in ScriptsView.test.tsx.
 */
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import ScriptPrivilegePanel, { parsePermissionIds } from './ScriptPrivilegePanel.tsx'
import type { ScriptMetadata } from './useScripts.ts'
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

const script: ScriptMetadata = {
  id: 'script-1',
  name: '<b>Patch</b>',
  description: '',
  version: null,
  author: '',
  tags: [],
  category: '',
  platform: [],
  shell: 'bash',
  parameters: [],
  created_at: '',
  updated_at: '',
  idempotent: false,
  timeout: 0,
  run_pick: false,
}

function renderPanel() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <ScriptPrivilegePanel script={script} />
      </AuthProvider>
    </MemoryRouter>,
  )
}

describe('parsePermissionIds', () => {
  it('trims lines and drops blanks', () => {
    expect(parsePermissionIds(' a:b \n\n c:d\n')).toEqual(['a:b', 'c:d'])
  })
})

function perms(overrides: Record<string, unknown> = {}) {
  return {
    script_id: 'script-1',
    version: '1.0.0',
    state: 'edited',
    items: ['steward:read-dna'],
    basic_set: ['base:perm'],
    effective: ['steward:read-dna', 'base:perm'],
    set_by: '<i>alice</i>',
    set_at: '2026-01-01T00:00:00Z',
    revision: 3,
    approval_hash: 'hash-A',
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

const versioned: ScriptMetadata = {
  ...script,
  version: { major: 1, minor: 0, patch: 0, prerelease: '', build_meta: '' },
}

function renderVersioned() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <ScriptPrivilegePanel script={versioned} />
      </AuthProvider>
    </MemoryRouter>,
  )
}

function permCalls(method: string) {
  return fetchMock.mock.calls.filter(
    ([u, i]) => String(u).includes('/permissions') && (i?.method ?? 'GET') === method,
  )
}

describe('ScriptPrivilegePanel version permissions', () => {
  it('loads the default version and renders an edited record as text', async () => {
    fetchMock.mockResolvedValue(ok(perms()))
    renderVersioned()
    await waitFor(() => expect(screen.getByTestId('permissions-state')).toHaveTextContent('edited'))
    expect(String(fetchMock.mock.calls[0]![0])).toBe('/api/v1/scripts/script-1/versions/1.0.0/permissions')
    expect(screen.getByTestId('permissions-items')).toHaveTextContent('steward:read-dna')
    expect(screen.getByTestId('permissions-basic')).toHaveTextContent('base:perm')
    expect(screen.getByTestId('permissions-effective')).toHaveTextContent('base:perm')
    expect(screen.getByTestId('permissions-set-by')).toHaveTextContent('Set by <i>alice</i> at 2026-01-01T00:00:00Z')
    expect(screen.getByTestId('permissions-items-input')).toHaveValue('steward:read-dna')
  })

  it('renders a received record with no set-by line', async () => {
    fetchMock.mockResolvedValue(
      ok(perms({ state: 'received', items: [], basic_set: [], effective: [], set_by: undefined, set_at: undefined, revision: 0 })),
    )
    renderVersioned()
    await waitFor(() => expect(screen.getByTestId('permissions-state')).toHaveTextContent('received'))
    expect(screen.queryByTestId('permissions-set-by')).toBeNull()
    expect(screen.getByTestId('permissions-items')).toHaveTextContent('None')
  })

  it('renders an ancestor-owned list without "set by"', async () => {
    fetchMock.mockResolvedValue(ok(perms({ set_by: undefined, set_at: undefined })))
    renderVersioned()
    await waitFor(() => expect(screen.getByTestId('permissions-state')).toHaveTextContent('edited'))
    expect(screen.queryByText(/Set by/)).toBeNull()
  })

  it('save sends items, approval_hash and revision and shows the result', async () => {
    fetchMock.mockResolvedValueOnce(ok(perms()))
    renderVersioned()
    await waitFor(() => screen.getByTestId('permissions-items-input'))
    fetchMock.mockResolvedValueOnce(
      ok(perms({ items: ['a:b', 'c:d'], effective: ['a:b', 'c:d'], revision: 4, approval_hash: 'hash-A' })),
    )
    fireEvent.change(screen.getByTestId('permissions-items-input'), { target: { value: ' a:b \n\nc:d\n' } })
    fireEvent.click(screen.getByTestId('permissions-save-btn'))
    await waitFor(() => expect(screen.getByTestId('permissions-saved')).toBeInTheDocument())
    const put = permCalls('PUT')[0]!
    expect(JSON.parse(String(put[1]?.body))).toEqual({
      items: ['a:b', 'c:d'],
      approval_hash: 'hash-A',
      revision: 3,
    })
    expect(screen.getByTestId('permissions-items')).toHaveTextContent('a:b')
    expect(screen.getByTestId('permissions-items')).toHaveTextContent('c:d')
  })

  it('allows saving an empty list', async () => {
    fetchMock.mockResolvedValueOnce(ok(perms()))
    renderVersioned()
    await waitFor(() => screen.getByTestId('permissions-items-input'))
    fetchMock.mockResolvedValueOnce(ok(perms({ items: [], effective: ['base:perm'], revision: 4 })))
    fireEvent.change(screen.getByTestId('permissions-items-input'), { target: { value: '' } })
    fireEvent.click(screen.getByTestId('permissions-save-btn'))
    await waitFor(() => expect(screen.getByTestId('permissions-saved')).toBeInTheDocument())
    expect(JSON.parse(String(permCalls('PUT')[0]![1]?.body)).items).toEqual([])
  })

  it('409 shows the message and a reload that refetches', async () => {
    fetchMock.mockResolvedValueOnce(ok(perms()))
    renderVersioned()
    await waitFor(() => screen.getByTestId('permissions-items-input'))
    fetchMock.mockResolvedValueOnce(fail(409, 'PERMISSIONS_CHANGED', 'edited by someone else'))
    fireEvent.click(screen.getByTestId('permissions-save-btn'))
    await waitFor(() => expect(screen.getByTestId('permissions-error')).toHaveTextContent('edited by someone else'))
    fetchMock.mockResolvedValueOnce(ok(perms({ revision: 9 })))
    fireEvent.click(screen.getByTestId('permissions-reload-btn'))
    await waitFor(() => expect(permCalls('GET')).toHaveLength(2))
    await waitFor(() => expect(screen.queryByTestId('permissions-error')).toBeNull())
  })

  it('403 and 422 show the server message without a reload offer', async () => {
    fetchMock.mockResolvedValueOnce(ok(perms()))
    renderVersioned()
    await waitFor(() => screen.getByTestId('permissions-items-input'))
    fetchMock.mockResolvedValueOnce(fail(403, 'INSUFFICIENT_PERMISSIONS', 'you do not hold x:y'))
    fireEvent.click(screen.getByTestId('permissions-save-btn'))
    await waitFor(() => expect(screen.getByTestId('permissions-error')).toHaveTextContent('you do not hold x:y'))
    expect(screen.queryByTestId('permissions-reload-btn')).toBeNull()
    fetchMock.mockResolvedValueOnce(fail(422, 'PERMISSIONS_NOT_SETTABLE', 'unknown permission nope'))
    fireEvent.click(screen.getByTestId('permissions-save-btn'))
    await waitFor(() => expect(screen.getByTestId('permissions-error')).toHaveTextContent('unknown permission nope'))
    expect(screen.queryByTestId('permissions-reload-btn')).toBeNull()
  })

  it('ignores a late response for a previously selected version', async () => {
    let resolveFirst: (r: Response) => void = () => {}
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/versions/1.0.0/')) {
        return new Promise<Response>((resolve) => {
          resolveFirst = resolve
        })
      }
      return Promise.resolve(ok(perms({ version: '2.0.0', items: ['new:perm'], effective: ['new:perm'] })))
    })
    renderVersioned()
    fireEvent.change(screen.getByTestId('permissions-version'), { target: { value: '2.0.0' } })
    fireEvent.click(screen.getByTestId('permissions-load-btn'))
    await waitFor(() => expect(screen.getByTestId('permissions-record-version')).toHaveTextContent('2.0.0'))
    resolveFirst(ok(perms({ items: ['old:perm'], effective: ['old:perm'] })))
    await new Promise((r) => setTimeout(r, 20))
    expect(screen.getByTestId('permissions-record-version')).toHaveTextContent('2.0.0')
    expect(screen.queryByText('old:perm')).toBeNull()
  })
})

describe('ScriptPrivilegePanel', () => {
  it('renders the script name as text, not HTML', () => {
    renderPanel()
    expect(screen.getByText('Privilege for <b>Patch</b>')).toBeInTheDocument()
  })

  it('drops blank and removed binding rows from the PUT body', async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ data: {}, timestamp: 'x' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    renderPanel()
    const add = screen.getByTestId('privilege-add-binding-btn')
    fireEvent.click(add)
    fireEvent.click(add)
    fireEvent.click(add)
    fireEvent.change(screen.getByLabelText('Binding parameter 1'), { target: { value: 'keep' } })
    fireEvent.change(screen.getByLabelText('Binding platform 1'), { target: { value: 'windows' } })
    fireEvent.change(screen.getByLabelText('Binding parameter 3'), { target: { value: 'gone' } })
    fireEvent.click(screen.getByLabelText('Remove binding 3'))
    fireEvent.click(screen.getByTestId('privilege-save-btn'))

    await waitFor(() => expect(screen.getByTestId('privilege-saved')).toBeInTheDocument())
    expect(JSON.parse(String(fetchMock.mock.calls[0]![1]?.body))).toEqual({
      param_platform_bindings: { keep: 'windows' },
    })
  })
})
