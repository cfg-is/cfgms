// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { onStepUpRequired } from '../api/client.ts'
import { MAX_BODY_BYTES, OVERSIZE_MESSAGE, normalizeSha256, useArtifacts } from './useArtifacts.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockReset()
})
afterEach(() => vi.unstubAllGlobals())

function bigFile(): File {
  const f = new File(['x'], 'big.bin')
  Object.defineProperty(f, 'size', { value: MAX_BODY_BYTES + 1 })
  return f
}

describe('useArtifacts', () => {
  it('upload sends PUT with the file as body and reports success', async () => {
    fetchMock.mockResolvedValue(new Response('{}', { status: 200 }))
    const changed = vi.fn()
    const { result } = renderHook(() => useArtifacts(changed))
    const file = new File(['abc'], 'a.bin')
    await act(async () => {
      expect(await result.current.upload({ platform: 'linux', arch: 'amd64', version: ' 1.2.3 ', signature: ' c2ln\n', file })).toBe(true)
    })
    const [url, init] = fetchMock.mock.calls[0]!
    expect(url).toBe('/api/v1/installer/artifacts/linux/amd64?signature=c2ln&version=1.2.3')
    expect(init?.method).toBe('PUT')
    expect(init?.body).toBe(file)
    expect(changed).toHaveBeenCalled()
  })

  it('upload refuses an empty or blank signature without a request', async () => {
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    for (const signature of ['', '  ']) {
      await act(async () => {
        expect(await result.current.upload({ platform: 'linux', arch: 'amd64', version: '1.2.3', signature, file: new File(['a'], 'a') })).toBe(false)
      })
    }
    expect(fetchMock).not.toHaveBeenCalled()
    expect(result.current.error).toMatch(/signature/i)
  })

  it('upload refuses an empty or blank version without a request', async () => {
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    for (const version of ['', '  ']) {
      await act(async () => {
        expect(await result.current.upload({ platform: 'linux', arch: 'amd64', version, signature: 'c2ln', file: new File(['a'], 'a') })).toBe(false)
      })
    }
    expect(fetchMock).not.toHaveBeenCalled()
    expect(result.current.error).toMatch(/version/i)
  })

  it('refuses an oversize upload without a request and states the limit', async () => {
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    await act(async () => {
      expect(await result.current.upload({ platform: 'linux', arch: 'amd64', version: '1.2.3', signature: 'c2ln', file: bigFile() })).toBe(false)
    })
    expect(fetchMock).not.toHaveBeenCalled()
    expect(result.current.error).toBe(OVERSIZE_MESSAGE)
    expect(OVERSIZE_MESSAGE).toContain('64 MiB')
  })

  it('publish refuses a missing signature without a request', async () => {
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    await act(async () => {
      expect(
        await result.current.publish({ version: '1.0.0', platform: 'linux', arch: 'amd64', signature: ' ', file: new File(['a'], 'a') }),
      ).toBe(false)
    })
    expect(fetchMock).not.toHaveBeenCalled()
    expect(result.current.error).toMatch(/signature/i)
  })

  it('publish encodes the signature in the query', async () => {
    fetchMock.mockResolvedValue(new Response('{}', { status: 201 }))
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    await act(async () => {
      await result.current.publish({ version: '1.0.0', platform: 'linux', arch: 'amd64', signature: 'a+b/c==', file: new File(['a'], 'a') })
    })
    expect(fetchMock.mock.calls[0]![0]).toBe(
      '/api/v1/installer/steward-binaries/1.0.0/linux/amd64?signature=a%2Bb%2Fc%3D%3D',
    )
  })

  it('surfaces the server message on rejection', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ error: { message: 'bad sig' } }), { status: 400 }))
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    await act(async () => {
      await result.current.publish({ version: '1', platform: 'linux', arch: 'amd64', signature: 's', file: new File(['a'], 'a') })
    })
    expect(result.current.error).toBe('Publish failed — bad sig')
  })
})

const HASH = 'ab'.repeat(32)
const approvalBody = (created: boolean) =>
  JSON.stringify({
    data: { version: '1.2.3', platform: 'linux', arch: 'amd64', sha256: HASH, approved_by: 'alice', approved_at: 't', created },
  })

describe('useArtifacts launcher publish and approve', () => {
  it('publish defaults to steward-binaries and routes a launcher to launchers', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(new Response('{}', { status: 200 })))
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    const file = new File(['a'], 'a')
    await act(async () => {
      await result.current.publish({ version: '1.2.3', platform: 'linux', arch: 'amd64', signature: 's', file })
    })
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/installer/steward-binaries/1.2.3/linux/amd64?signature=s')
    await act(async () => {
      await result.current.publish({ kind: 'launcher', version: '1.2.3', platform: 'linux', arch: 'amd64', signature: 's', file })
    })
    expect(fetchMock.mock.calls[1]![0]).toBe('/api/v1/installer/launchers/1.2.3/linux/amd64?signature=s')
    expect(result.current.note).toBe('Published launcher 1.2.3 for linux/amd64.')
  })

  it('normalizes the sha256', () => {
    expect(normalizeSha256(` sha256:${HASH.toUpperCase()} `)).toBe(HASH)
    expect(normalizeSha256('abc')).toBeNull()
  })

  it.each([
    ['steward', '/api/v1/installer/steward-binaries/1.2.3/linux/amd64/approve', 'steward binary'],
    ['launcher', '/api/v1/installer/launchers/1.2.3/linux/amd64/approve', 'launcher'],
  ] as const)('approve %s hits its own route with the normalised body', async (kind, url, noun) => {
    fetchMock.mockResolvedValue(new Response(approvalBody(true), { status: 200 }))
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    await act(async () => {
      expect(await result.current.approve({ kind, version: '1.2.3', platform: 'linux', arch: 'amd64', sha256: `sha256:${HASH.toUpperCase()}` })).toBe(true)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(fetchMock.mock.calls[0]![0]).toBe(url)
    expect(JSON.parse(String(fetchMock.mock.calls[0]![1]?.body))).toEqual({ sha256: HASH })
    expect(result.current.note).toBe(`Approved ${noun} 1.2.3 linux/amd64 (approved by alice).`)
  })

  it('reports Already approved when created is false', async () => {
    fetchMock.mockResolvedValue(new Response(approvalBody(false), { status: 200 }))
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    await act(async () => {
      await result.current.approve({ kind: 'launcher', version: '1.2.3', platform: 'linux', arch: 'amd64', sha256: HASH })
    })
    expect(result.current.note).toMatch(/^Already approved launcher 1\.2\.3 linux\/amd64/)
  })

  it('maps 409, 404 and 503, and rejects a malformed response', async () => {
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    const p = { kind: 'steward', version: '1.2.3', platform: 'linux', arch: 'amd64', sha256: HASH } as const
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ error: { code: 'HASH_MISMATCH', message: 'x' } }), { status: 409 }))
    await act(async () => { expect(await result.current.approve(p)).toBe(false) })
    expect(result.current.error).toMatch(/does not match/)
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: { code: 'BINARY_NOT_FOUND', message: 'Steward binary not found' } }), { status: 404 }),
    )
    await act(async () => { await result.current.approve(p) })
    expect(result.current.error).toMatch(/publish it first/)
    for (const code of ['APPROVAL_UNAVAILABLE', 'AUDIT_UNAVAILABLE']) {
      fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ error: { code, message: 'x' } }), { status: 503 }))
      await act(async () => { await result.current.approve(p) })
      expect(result.current.error).toMatch(/Approval is temporarily unavailable/)
    }
    fetchMock.mockResolvedValueOnce(new Response('{"data":{}}', { status: 200 }))
    await act(async () => { expect(await result.current.approve(p)).toBe(false) })
    expect(result.current.error).toMatch(/unexpected response/)
  })

  it('gives a 503 SERVICE_UNAVAILABLE the generic failure with the server message', async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ error: { code: 'SERVICE_UNAVAILABLE', message: 'Binary storage not available' } }), { status: 503 }),
    )
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    await act(async () => {
      expect(await result.current.approve({ kind: 'launcher', version: '1.2.3', platform: 'linux', arch: 'amd64', sha256: HASH })).toBe(false)
    })
    expect(result.current.error).toBe('Approve failed — Binary storage not available')
  })

  it('gives an uncoded 404 the generic failure rather than the not-published message', async () => {
    fetchMock.mockResolvedValue(new Response('{}', { status: 404 }))
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    await act(async () => {
      expect(await result.current.approve({ kind: 'steward', version: '1.2.3', platform: 'linux', arch: 'amd64', sha256: HASH })).toBe(false)
    })
    expect(result.current.error).toBe('Approve failed — 404')
  })

  it('says the passkey check was cancelled and sends no second request when the approve tap is cancelled', async () => {
    const listener = vi.fn(() => Promise.resolve(null))
    onStepUpRequired(listener)
    try {
      fetchMock.mockResolvedValue(
        new Response(JSON.stringify({ error: 'step_up_required' }), {
          status: 401,
          headers: {
            'WWW-Authenticate':
              'CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="installer:approve:steward"',
          },
        }),
      )
      const { result } = renderHook(() => useArtifacts(vi.fn()))
      await act(async () => {
        expect(await result.current.approve({ kind: 'launcher', version: '1.2.3', platform: 'linux', arch: 'amd64', sha256: HASH })).toBe(false)
      })
      expect(listener).toHaveBeenCalledTimes(1)
      expect(fetchMock).toHaveBeenCalledTimes(1)
      expect(result.current.error).toBe('The passkey check was cancelled — nothing was sent.')
      expect(result.current.note).toBeNull()
    } finally {
      onStepUpRequired(null)
    }
  })

  it('approve refuses an invalid sha256 without a request', async () => {
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    await act(async () => {
      expect(await result.current.approve({ kind: 'steward', version: '1', platform: 'linux', arch: 'amd64', sha256: 'zz' })).toBe(false)
    })
    expect(fetchMock).not.toHaveBeenCalled()
  })
})
