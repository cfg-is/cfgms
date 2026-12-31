// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { onStepUpRequired } from '../api/client.ts'
import { MAX_BODY_BYTES, OVERSIZE_MESSAGE, normalizeSha256, useArtifacts } from './useArtifacts.ts'
import { contractCall, contractResponse } from './launcherApiContract.ts'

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
// Requests and stand-in responses for the launcher and steward-binary routes come
// from the launcher API contract the controller test replays through the real router.
const COORDS = { version: '1.2.3', platform: 'linux', arch: 'amd64' }
const APPROVAL = { ...COORDS, sha256: HASH, approved_by: 'alice', approved_at: 't' }

describe('useArtifacts launcher publish and approve', () => {
  it('publish defaults to steward-binaries and routes a launcher to launchers', async () => {
    const vars = { ...COORDS, signature: 's' }
    fetchMock.mockImplementation((input) =>
      Promise.resolve(
        contractResponse(String(input).includes('/launchers/') ? 'launcher.publish' : 'steward-binary.publish', vars),
      ),
    )
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    const steward = contractCall('steward-binary.publish', vars)
    const launcher = contractCall('launcher.publish', vars)
    const file = new File([launcher.file ?? ''], 'a')
    await act(async () => {
      await result.current.publish({ version: '1.2.3', platform: 'linux', arch: 'amd64', signature: 's', file })
    })
    expect(steward.url).toBe('/api/v1/installer/steward-binaries/1.2.3/linux/amd64?signature=s')
    expect(fetchMock.mock.calls[0]![0]).toBe(steward.url)
    expect(fetchMock.mock.calls[0]![1]?.method).toBe(steward.method)
    await act(async () => {
      await result.current.publish({ kind: 'launcher', version: '1.2.3', platform: 'linux', arch: 'amd64', signature: 's', file })
    })
    expect(launcher.url).toBe('/api/v1/installer/launchers/1.2.3/linux/amd64?signature=s')
    expect(fetchMock.mock.calls[1]![0]).toBe(launcher.url)
    expect(fetchMock.mock.calls[1]![1]?.method).toBe(launcher.method)
    expect(fetchMock.mock.calls[1]![1]?.body).toBe(file)
    expect(launcher.contentType).toBe('application/octet-stream')
    expect(new Headers(fetchMock.mock.calls[1]![1]?.headers).get('Content-Type')).toBe(launcher.contentType)
    expect(new Headers(fetchMock.mock.calls[0]![1]?.headers).get('Content-Type')).toBe(steward.contentType)
    expect(result.current.note).toBe('Published launcher 1.2.3 for linux/amd64.')
  })

  it('publish encodes the signature like the contract path', async () => {
    const vars = { ...COORDS, signature: 'a+b/c==' }
    fetchMock.mockResolvedValue(contractResponse('launcher.publish', vars))
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    await act(async () => {
      expect(
        await result.current.publish({ kind: 'launcher', ...COORDS, signature: 'a+b/c==', file: new File(['a'], 'a') }),
      ).toBe(true)
    })
    expect(fetchMock.mock.calls[0]![0]).toBe(contractCall('launcher.publish', vars).url)
  })

  it('normalizes the sha256', () => {
    expect(normalizeSha256(` sha256:${HASH.toUpperCase()} `)).toBe(HASH)
    expect(normalizeSha256('abc')).toBeNull()
  })

  it.each([
    ['steward', '/api/v1/installer/steward-binaries/1.2.3/linux/amd64/approve', 'steward binary'],
    ['launcher', '/api/v1/installer/launchers/1.2.3/linux/amd64/approve', 'launcher'],
  ] as const)('approve %s hits its own route with the normalised body', async (kind, url, noun) => {
    const entry = kind === 'launcher' ? 'launcher.approve' : 'steward-binary.approve'
    fetchMock.mockResolvedValue(contractResponse(entry, APPROVAL))
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    await act(async () => {
      expect(await result.current.approve({ kind, version: '1.2.3', platform: 'linux', arch: 'amd64', sha256: `sha256:${HASH.toUpperCase()}` })).toBe(true)
    })
    const want = contractCall(entry, APPROVAL)
    expect(want.url).toBe(url)
    expect(want.body).toEqual({ sha256: HASH })
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(fetchMock.mock.calls[0]![0]).toBe(want.url)
    expect(fetchMock.mock.calls[0]![1]?.method).toBe(want.method)
    expect(JSON.parse(String(fetchMock.mock.calls[0]![1]?.body))).toEqual(want.body)
    expect(new Headers(fetchMock.mock.calls[0]![1]?.headers).get('Content-Type')).toBe(want.contentType)
    expect(result.current.note).toBe(`Approved ${noun} 1.2.3 linux/amd64 (approved by alice).`)
  })

  it('reports Already approved when created is false', async () => {
    fetchMock.mockResolvedValue(contractResponse('launcher.approve.again', APPROVAL))
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    await act(async () => {
      await result.current.approve({ kind: 'launcher', version: '1.2.3', platform: 'linux', arch: 'amd64', sha256: HASH })
    })
    expect(result.current.note).toMatch(/^Already approved launcher 1\.2\.3 linux\/amd64/)
  })

  it('maps 409, 404 and 503, and rejects a malformed response', async () => {
    const { result } = renderHook(() => useArtifacts(vi.fn()))
    const p = { kind: 'steward', version: '1.2.3', platform: 'linux', arch: 'amd64', sha256: HASH } as const
    fetchMock.mockResolvedValueOnce(contractResponse('steward-binary.approve.hash_mismatch', { message: 'x' }))
    await act(async () => { expect(await result.current.approve(p)).toBe(false) })
    expect(result.current.error).toMatch(/does not match/)
    fetchMock.mockResolvedValueOnce(
      contractResponse('steward-binary.approve.not_published', { message: 'Steward binary not found' }),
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
