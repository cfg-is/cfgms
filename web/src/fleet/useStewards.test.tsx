// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * useStewards launcher fields (Epic #6896). Global fetch is stubbed with the
 * steward list response from the launcher API contract, which the controller
 * test replays through the real router; the real apiFetch, hook and columns run.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { TenantScopeProvider } from '../shell/TenantScopeContext.tsx'
import { contractCall, contractResponse } from '../installer/launcherApiContract.ts'
import { COLUMNS } from './columns.ts'
import { parseStewardPage, useStewards } from './useStewards.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockReset()
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const wrapper = ({ children }: { children: ReactNode }) => <TenantScopeProvider rootPath="root">{children}</TenantScopeProvider>

const VARS = {
  steward_id: 'stw-1',
  launcher_version: 'v1.4.0',
  launcher_sha256: 'ab'.repeat(32),
  launcher_change_version: 'v1.6.0',
}

describe('useStewards launcher fields', () => {
  it('requests the page the contract names and parses the reported launcher', async () => {
    fetchMock.mockResolvedValue(contractResponse('stewards.list', VARS))
    const { result } = renderHook(() => useStewards(50, 0), { wrapper })
    await waitFor(() => expect(result.current.page).not.toBeNull())

    const want = contractCall('stewards.list', VARS)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(String(fetchMock.mock.calls[0]![0])).toBe(want.url)
    expect(fetchMock.mock.calls[0]![1]?.method ?? 'GET').toBe(want.method)

    const steward = result.current.page?.stewards[0]
    expect(steward).toMatchObject({
      id: 'stw-1',
      launcher_version: 'v1.4.0',
      launcher_sha256: 'ab'.repeat(32),
      launcher_change_state: 'rolled_back',
      launcher_change_version: 'v1.6.0',
    })
    if (steward === undefined) return
    expect(COLUMNS.find((c) => c.key === 'launcher')?.value(steward)).toBe('v1.4.0')
    expect(COLUMNS.find((c) => c.key === 'launcher_change')?.value(steward)).toBe('rolled back (v1.6.0)')
  })
})

describe('parseStewardPage launcher placement fields', () => {
  const parse = (fields: Record<string, unknown>) =>
    parseStewardPage({ stewards: [{ id: 'stw-1', ...fields }], total: 1, limit: 50, offset: 0 })
      .stewards[0]

  it('parses the declared version, placement state and error', () => {
    const fields = {
      launcher_declared_version: 'v1.4.0',
      launcher_placement_state: 'failed',
      launcher_placement_error: 'disk full',
    }
    expect(parse(fields)).toEqual({ id: 'stw-1', ...fields })
  })

  it('ignores non-string values', () => {
    expect(
      parse({
        launcher_declared_version: 14,
        launcher_placement_state: true,
        launcher_placement_error: { reason: 'x' },
      }),
    ).toEqual({ id: 'stw-1' })
  })
})
