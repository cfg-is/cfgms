// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/* useLauncherRollout test suite (Epic #6896). Global fetch is stubbed; the real apiFetch and hook run. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, renderHook } from '@testing-library/react'
import { isValidLauncherVersion, parseLauncherDeclaration, useLauncherRollout } from './useLauncherRollout.ts'
import { contractCall, contractResponse } from './launcherApiContract.ts'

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

// Requests and stand-in responses come from the launcher API contract the
// controller test replays through the real router.
const S1 = { steward_id: 's1', version: 'v1.2.3' }
const TENANT = { tenant_id: 'acme-corp', version: 'v1.2.3' }
const declared = (vars: Record<string, string>) => contractResponse('rollout.get.steward.declared', vars)

function lastCall() {
  const [url, init] = fetchMock.mock.calls.at(-1) ?? []
  return { url: String(url), method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) : undefined }
}

function lastContentType(): string | null {
  return new Headers(fetchMock.mock.calls.at(-1)?.[1]?.headers).get('Content-Type')
}

describe('useLauncherRollout', () => {
  it('load sends GET with steward_id and stores the declaration', async () => {
    fetchMock.mockResolvedValue(declared(S1))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.load({ kind: 'steward', value: ' s1 ' }))
    const want = contractCall('rollout.get.steward.declared', S1)
    expect(want.url).toBe('/api/v1/launcher-rollout?steward_id=s1')
    expect(lastCall()).toMatchObject({ url: want.url, method: want.method })
    expect(result.current.declaration).toMatchObject({ version: 'v1.2.3', declared: true, allowDowngrade: false })
  })

  it('load sends a tenant ID', async () => {
    fetchMock.mockResolvedValue(contractResponse('rollout.get.tenant.undeclared', TENANT))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.load({ kind: 'tenant', value: 'acme-corp' }))
    const want = contractCall('rollout.get.tenant.undeclared', TENANT)
    expect(want.url).toBe('/api/v1/launcher-rollout?tenant_id=acme-corp')
    expect(lastCall()).toMatchObject({ url: want.url, method: want.method })
    expect(result.current.declaration?.declared).toBe(false)
  })

  it('load URL-encodes the target in the query (request only)', async () => {
    // A slash is not a valid tenant ID: the controller answers 404 TENANT_NOT_FOUND.
    fetchMock.mockResolvedValue(res(404, { error: { code: 'TENANT_NOT_FOUND', message: 'Tenant not found' } }))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.load({ kind: 'tenant', value: 'a/b&c' }))
    expect(lastCall()).toMatchObject({ url: '/api/v1/launcher-rollout?tenant_id=a%2Fb%26c', method: 'GET' })
    expect(result.current.declaration).toBeNull()
  })

  it('rollOut posts one target field and the version', async () => {
    fetchMock.mockResolvedValueOnce(contractResponse('rollout.start.steward', S1))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.rollOut({ kind: 'steward', value: 's1' }, ' v1.2.3 '))
    const steward = contractCall('rollout.start.steward', S1)
    expect(steward.body).toEqual({ steward_id: 's1', version: 'v1.2.3' })
    expect(lastCall()).toEqual({ url: steward.url, method: steward.method, body: steward.body })
    expect(lastContentType()).toBe(steward.contentType)
    expect(steward.url).toBe('/api/v1/launcher-rollout')
    expect(result.current.declaration).toMatchObject({ stewardId: 's1', version: 'v1.2.3', declared: true })
    fetchMock.mockResolvedValueOnce(contractResponse('rollout.start.tenant', TENANT))
    await act(() => result.current.rollOut({ kind: 'tenant', value: 'acme-corp' }, 'v1.2.3'))
    const tenant = contractCall('rollout.start.tenant', TENANT)
    expect(tenant.body).toEqual({ tenant_id: 'acme-corp', version: 'v1.2.3' })
    expect(lastCall()).toEqual({ url: tenant.url, method: tenant.method, body: tenant.body })
    expect(lastContentType()).toBe(tenant.contentType)
    expect(result.current.declaration).toMatchObject({ tenantId: 'acme-corp', version: 'v1.2.3', declared: true })
  })

  it('halt posts only the target', async () => {
    fetchMock.mockResolvedValue(contractResponse('rollout.halt.tenant', TENANT))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.halt({ kind: 'tenant', value: 'acme-corp' }))
    const want = contractCall('rollout.halt.tenant', TENANT)
    expect(want).toMatchObject({ url: '/api/v1/launcher-rollout/halt', method: 'POST', body: { tenant_id: 'acme-corp' } })
    expect(lastCall()).toEqual({ url: want.url, method: want.method, body: want.body })
    expect(lastContentType()).toBe(want.contentType)
    expect(result.current.declaration?.declared).toBe(false)
  })

  it('rollBack posts target and version', async () => {
    const vars = { steward_id: 's1', older_version: 'v1.0.0' }
    fetchMock.mockResolvedValue(contractResponse('rollout.rollback.steward', vars))
    const { result } = renderHook(() => useLauncherRollout())
    await act(() => result.current.rollBack({ kind: 'steward', value: 's1' }, 'v1.0.0'))
    const want = contractCall('rollout.rollback.steward', vars)
    expect(want).toMatchObject({ url: '/api/v1/launcher-rollout/rollback', method: 'POST', body: { steward_id: 's1', version: 'v1.0.0' } })
    expect(lastCall()).toEqual({ url: want.url, method: want.method, body: want.body })
    expect(lastContentType()).toBe(want.contentType)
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
      resolveA(declared({ ...S1, steward_id: 'A' }))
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
      resolvers[1]?.(declared({ steward_id: 'B', version: 'v2.0.0' }))
      await p2
      resolvers[0]?.(declared({ ...S1, steward_id: 'A' }))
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
