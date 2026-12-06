// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { RunError, cancelWorkflowRun, startWorkflowRun } from './runInputs.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

describe('startWorkflowRun — tenant and origin', () => {
  it('POSTs to the encoded path with tenant and origin and the body', async () => {
    fetchMock.mockResolvedValue(json(202, { execution_id: 'e-1', tenant_id: 'client 1' }))
    const id = await startWorkflowRun('patch fleet', { dry: true }, { k: 'v' }, { tenant: 'client 1', origin: 'msp/a' })
    expect(id).toBe('e-1')
    const [url, init] = fetchMock.mock.calls[0]!
    expect(url).toBe('/api/v1/workflows/patch%20fleet/execute?tenant=client%201&origin=msp%2Fa')
    expect(init?.method).toBe('POST')
    expect(JSON.parse(String(init?.body))).toEqual({ variables: { k: 'v' }, inputs: { dry: true } })
  })

  it('sends no query when no target is given', async () => {
    fetchMock.mockResolvedValue(json(202, { execution_id: 'e-1' }))
    await startWorkflowRun('wf', {})
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/workflows/wf/execute')
  })

  it('sends origin alone for an entry with an origin and no chosen tenant', async () => {
    fetchMock.mockResolvedValue(json(202, { execution_id: 'e-1' }))
    await startWorkflowRun('wf', {}, {}, { tenant: '', origin: 'msp-a' })
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/workflows/wf/execute?origin=msp-a')
  })

  it.each([
    [404, { error: { code: 'TENANT_NOT_FOUND', message: 'Tenant not found' } }, 'TENANT_NOT_FOUND', /not available to you/],
    [409, { error: 'x', code: 'SHARED_VERSION_NOT_VERIFIED' }, 'SHARED_VERSION_NOT_VERIFIED', /could not be verified/],
    [403, { error: 'workflow start refused', code: 'START_REFUSED' }, 'START_REFUSED', /refused to start/],
    [503, { error: { code: 'SERVICE_UNAVAILABLE', message: 'm' } }, 'SERVICE_UNAVAILABLE', /could not be resolved/],
    [409, { error: 'x', code: 'WORKFLOW_NOT_SHAREABLE' }, 'WORKFLOW_NOT_SHAREABLE', /cannot be shared/],
  ])('throws a RunError with the sentence of a %i answer', async (status, body, code, sentence) => {
    fetchMock.mockResolvedValue(json(status, body))
    const err = await startWorkflowRun('wf', {}).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(RunError)
    expect((err as RunError).code).toBe(code)
    expect((err as RunError).message).toMatch(sentence)
  })

  it('carries the holders of an ambiguous name', async () => {
    fetchMock.mockResolvedValue(json(409, { error: 'x', code: 'WORKFLOW_NAME_AMBIGUOUS', holders: ['client-1', 'msp-a'] }))
    const err = (await startWorkflowRun('wf', {}).catch((e: unknown) => e)) as RunError
    expect(err.holders).toEqual(['client-1', 'msp-a'])
    expect(err.message).toContain('client-1, msp-a')
  })

  it('still reads per-input field errors and plain error text', async () => {
    fetchMock.mockResolvedValueOnce(json(400, { error: 'invalid inputs', fields: [{ field: 'n', message: 'required' }, 5, { field: 3 }] }))
    const err = (await startWorkflowRun('wf', {}).catch((e: unknown) => e)) as RunError
    expect(err.fieldErrors).toEqual({ n: 'required' })
    expect(err.message).toBe('invalid inputs')
    fetchMock.mockResolvedValueOnce(new Response('oops', { status: 500 }))
    const err2 = (await startWorkflowRun('wf', {}).catch((e: unknown) => e)) as RunError
    expect(err2.message).toBe('Run failed — 500')
  })

  it('returns null when the answer names no execution', async () => {
    fetchMock.mockResolvedValue(json(202, {}))
    expect(await startWorkflowRun('wf', {})).toBeNull()
  })
})

describe('cancelWorkflowRun', () => {
  it('POSTs to the cancel route with tenant and origin', async () => {
    fetchMock.mockResolvedValue(json(200, { cancelled: 'e 1' }))
    await cancelWorkflowRun('wf', 'e 1', { tenant: 'client-1', origin: 'msp-a' })
    const [url, init] = fetchMock.mock.calls[0]!
    expect(url).toBe('/api/v1/workflows/wf/executions/e%201/cancel?tenant=client-1&origin=msp-a')
    expect(init?.method).toBe('POST')
  })

  it('throws the sentence of a refusal', async () => {
    fetchMock.mockResolvedValue(json(404, { error: { code: 'TENANT_NOT_FOUND', message: 'm' } }))
    await expect(cancelWorkflowRun('wf', 'e1', { tenant: 'x' })).rejects.toThrow(/not available to you/)
    fetchMock.mockResolvedValue(json(500, {}))
    await expect(cancelWorkflowRun('wf', 'e1')).rejects.toThrow('Cancel failed — 500')
  })
})
