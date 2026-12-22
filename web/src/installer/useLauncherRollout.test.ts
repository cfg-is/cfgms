// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/* useLauncherRollout test suite (Epic #6896). Global fetch is stubbed; the real apiFetch and hook run. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, renderHook } from '@testing-library/react'
import { isValidLauncherVersion, parseLauncherDeclaration, useLauncherRollout } from './useLauncherRollout.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockReset()
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const res = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

const decl = { steward_id: 's1', version: 'v1.2.3', allow_downgrade: false, declared: true }

function lastCall() {
  const [url, init] = fetchMock.mock.calls.at(-1) ?? []
  return { url: String(url), method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) : undefined }
}

describe('useLauncherRollout', () => {
  it('load sends GET with steward_id and stores the declaration', async () => {
    fetchMock.mockResolvedValue(res(200, decl))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.load({ kind: 'steward', value: ' s1 ' }))
    expect(lastCall()).toMatchObject({ url: '/api/v1/launcher-rollout?steward_id=s1', method: 'GET' })
    expect(result.current.declaration).toMatchObject({ version: 'v1.2.3', declared: true, allowDowngrade: false })
  })

  it('load encodes a tenant path', async () => {
    fetchMock.mockResolvedValue(res(200, { tenant_id: 'root/a', version: '', allow_downgrade: false, declared: false }))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.load({ kind: 'tenant', value: 'root/a' }))
    expect(lastCall().url).toBe('/api/v1/launcher-rollout?tenant_id=root%2Fa')
    expect(result.current.declaration?.declared).toBe(false)
  })

  it('rollOut posts one target field and the version', async () => {
    fetchMock.mockResolvedValue(res(200, decl))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.rollOut({ kind: 'steward', value: 's1' }, ' v1.2.3 '))
    expect(lastCall()).toEqual({ url: '/api/v1/launcher-rollout', method: 'POST', body: { steward_id: 's1', version: 'v1.2.3' } })
    await act(() => result.current.rollOut({ kind: 'tenant', value: 'root/a' }, 'v1.2.3'))
    expect(lastCall().body).toEqual({ tenant_id: 'root/a', version: 'v1.2.3' })
  })

  it('halt posts only the target', async () => {
    fetchMock.mockResolvedValue(res(200, { ...decl, declared: false }))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.halt({ kind: 'tenant', value: 'root/a' }))
    expect(lastCall()).toEqual({ url: '/api/v1/launcher-rollout/halt', method: 'POST', body: { tenant_id: 'root/a' } })
    expect(result.current.declaration?.declared).toBe(false)
  })

  it('rollBack posts target and version', async () => {
    fetchMock.mockResolvedValue(res(200, { ...decl, allow_downgrade: true }))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.rollBack({ kind: 'steward', value: 's1' }, 'v1.0.0'))
    expect(lastCall()).toEqual({ url: '/api/v1/launcher-rollout/rollback', method: 'POST', body: { steward_id: 's1', version: 'v1.0.0' } })
    expect(result.current.declaration?.allowDowngrade).toBe(true)
  })

  it('surfaces a server error message', async () => {
    fetchMock.mockResolvedValue(res(403, { error: { message: 'not allowed' } }))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.halt({ kind: 'steward', value: 's1' }))
    expect(result.current.error).toBe('Halt failed — not allowed')
    expect(result.current.busy).toBe(false)
  })

  it('reports a cancelled passkey check and a malformed body', async () => {
    fetchMock.mockResolvedValueOnce(res(401, {}))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.rollOut({ kind: 'steward', value: 's1' }, 'v1.2.3'))
    expect(result.current.error).toMatch(/passkey check was cancelled/)
    fetchMock.mockResolvedValueOnce(res(200, { nope: true }))
    await act(() => result.current.load({ kind: 'steward', value: 's1' }))
    expect(result.current.error).toMatch(/unexpected response/)
  })

  it('a 401 on the read is a sign-in error, not a passkey message', async () => {
    fetchMock.mockResolvedValue(res(401, {}))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.load({ kind: 'steward', value: 's1' }))
    expect(result.current.error).toMatch(/sign in|signed in/i)
    expect(result.current.error).not.toMatch(/passkey/)
  })

  it('ignores a stale response after reset', async () => {
    let resolveA: (r: Response) => void = () => {}
    fetchMock.mockImplementationOnce(() => new Promise<Response>((r) => { resolveA = r }))
    const { result } = renderHook(() => useLauncherRollout())
    let pending: Promise<void> = Promise.resolve()
    act(() => { pending = result.current.load({ kind: 'steward', value: 'A' }) })
    act(() => result.current.reset())
    expect(result.current.busy).toBe(false)
    await act(async () => {
      resolveA(res(200, { ...decl, steward_id: 'A' }))
      await pending
    })
    expect(result.current.declaration).toBeNull()
    expect(result.current.note).toBeNull()
  })

  it('only the latest of two overlapping requests lands', async () => {
    const resolvers: Array<(r: Response) => void> = []
    fetchMock.mockImplementation(() => new Promise<Response>((r) => { resolvers.push(r) }))
    const { result } = renderHook(() => useLauncherRollout())
    let p1: Promise<void> = Promise.resolve()
    let p2: Promise<void> = Promise.resolve()
    act(() => { p1 = result.current.load({ kind: 'steward', value: 'A' }) })
    act(() => { p2 = result.current.load({ kind: 'steward', value: 'B' }) })
    await act(async () => {
      resolvers[1]?.(res(200, { ...decl, steward_id: 'B', version: 'v2.0.0' }))
      await p2
      resolvers[0]?.(res(200, { ...decl, steward_id: 'A' }))
      await p1
    })
    expect(result.current.declaration?.stewardId).toBe('B')
  })

  it('validates versions and parses declarations', () => {
    expect(isValidLauncherVersion('v1.2.3')).toBe(true)
    expect(isValidLauncherVersion('v1.2.3-rc.1')).toBe(true)
    expect(isValidLauncherVersion('1.2.3')).toBe(false)
    expect(isValidLauncherVersion('v1.2')).toBe(false)
    expect(isValidLauncherVersion('v1.2.3+b5')).toBe(false)
    expect(isValidLauncherVersion('v1.2.3-')).toBe(false)
    expect(isValidLauncherVersion('')).toBe(false)
    expect(isValidLauncherVersion('1 2')).toBe(false)
    expect(isValidLauncherVersion('../x')).toBe(false)
    expect(parseLauncherDeclaration(null)).toBeNull()
    expect(parseLauncherDeclaration({ declared: 'yes' })).toBeNull()
  })
})
