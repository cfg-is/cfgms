// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  createNotifyChannel,
  NotifyChannelError,
  parseNotifyChannel,
  parseNotifyChannelList,
  removeNotifyChannel,
  validateNotifyChannelInput,
} from './useNotifyChannels.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  vi.unstubAllGlobals()
})

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

const wire = {
  id: 'nc-1',
  tenant_id: 't1',
  name: 'ops',
  display: 'https://hooks.example.test',
  created_by: 'u',
  created_at: '2026-12-01T00:00:00Z',
}

describe('parseNotifyChannel', () => {
  it('keeps exactly the API fields', () => {
    const parsed = parseNotifyChannel(wire)
    expect(parsed).toEqual({
      id: 'nc-1',
      tenant_id: 't1',
      name: 'ops',
      display: 'https://hooks.example.test',
      created_by: 'u',
      created_at: '2026-12-01T00:00:00Z',
    })
    expect(Object.keys(parsed ?? {}).sort()).toEqual(['created_at', 'created_by', 'display', 'id', 'name', 'tenant_id'])
  })

  it('rejects non-objects and a record without a string id, tenant or name; coerces the display fields', () => {
    expect(parseNotifyChannel(null)).toBeNull()
    expect(parseNotifyChannel('x')).toBeNull()
    expect(parseNotifyChannel([wire])).toBeNull()
    expect(parseNotifyChannel({ name: 'n' })).toBeNull()
    expect(parseNotifyChannel({ ...wire, name: 7 })).toBeNull()
    expect(parseNotifyChannel({ ...wire, id: 5 })).toBeNull()
    expect(parseNotifyChannel({ ...wire, tenant_id: undefined })).toBeNull()
    expect(parseNotifyChannel({ ...wire, display: 7, created_by: null })).toMatchObject({ display: '', created_by: '' })
  })
})

describe('parseNotifyChannelList', () => {
  it('parses the list, skips malformed items, and treats null/absent as empty', () => {
    expect(parseNotifyChannelList({ channels: [wire, { nope: true }, null], count: 3 })).toHaveLength(1)
    expect(parseNotifyChannelList({ channels: null })).toEqual([])
    expect(parseNotifyChannelList({ channels: [] })).toEqual([])
  })

  it('throws on a malformed payload', () => {
    expect(() => parseNotifyChannelList(null)).toThrow('unexpected response shape')
    expect(() => parseNotifyChannelList({})).toThrow('unexpected response shape')
    expect(() => parseNotifyChannelList('x')).toThrow('unexpected response shape')
    expect(() => parseNotifyChannelList([])).toThrow('unexpected response shape')
    expect(() => parseNotifyChannelList({ channels: 'x' })).toThrow('unexpected response shape')
  })
})

describe('validateNotifyChannelInput', () => {
  const ok = 'https://hooks.example.test/a'

  it('accepts a valid name and https address', () => {
    expect(validateNotifyChannelInput('ops', ok)).toBeNull()
    expect(validateNotifyChannelInput('ops', 'HTTPS://hooks.example.test:8443/a?b=c%20d#f')).toBeNull()
    expect(validateNotifyChannelInput('  ops  ', `  ${ok}  `)).toBeNull()
  })

  it.each([
    ['', ok, /name is required/i],
    ['   ', ok, /name is required/i],
    ['x'.repeat(129), ok, /at most 128 bytes/],
    ['bad\u0007name', ok, /control or formatting/],
    ['bad\u200Bname', ok, /control or formatting/],
    ['bad\u202Ename', ok, /control or formatting/],
    ['ops', '', /address is required/i],
    ['ops', 'https://h.test/' + 'a'.repeat(2048), /at most 2048 bytes/],
    ['ops', 'https://h.test/{{x}}', /template/],
    ['ops', 'https://h.test/a"b', /quote/],
    ['ops', 'https://h.test/a\\b', /backslash/],
    ['ops', 'https://h.test/a b', /space/],
    ['ops', 'https://h.test/a\tb', /control character/],
    ['ops', 'https://h.test/\u00e9', /non-ASCII/],
    ['ops', 'http://h.test/a', /start with https/],
    ['ops', 'ftp://h.test/a', /start with https/],
    ['ops', 'h.test/a', /start with https/],
    ['ops', 'https://user@h.test/a', /user information/],
    ['ops', 'https://h.test/a@b', null],
    ['ops', 'https:///a', /needs a host/],
    ['ops', 'https://:443/a', /needs a host/],
  ])('%j / %j', (name, url, message) => {
    const got = validateNotifyChannelInput(name, url)
    if (message === null) expect(got).toBeNull()
    else expect(got).toMatch(message)
  })

  it('counts bytes, not characters', () => {
    // 43 three-byte characters are 129 bytes but 43 characters.
    expect(validateNotifyChannelInput('\u4e2d'.repeat(43), ok)).toMatch(/at most 128 bytes/)
    expect(validateNotifyChannelInput('\u4e2d'.repeat(42), ok)).toBeNull()
    // Exactly 2048 bytes is accepted, one more is not.
    const pad = 2048 - 'https://h.test/'.length
    expect(validateNotifyChannelInput('ops', 'https://h.test/' + 'a'.repeat(pad))).toBeNull()
    expect(validateNotifyChannelInput('ops', 'https://h.test/' + 'a'.repeat(pad + 1))).toMatch(/at most 2048 bytes/)
    expect(validateNotifyChannelInput('x'.repeat(128), ok)).toBeNull()
  })

  it('never echoes the address in a message', () => {
    for (const url of ['http://h.test/secrettoken', 'https://u:p@h.test/secrettoken', 'https://h.test/{{secrettoken', 'https://h.test/ secrettoken']) {
      expect(validateNotifyChannelInput('ops', url)).not.toContain('secrettoken')
    }
  })
})

describe('createNotifyChannel / removeNotifyChannel', () => {
  it('posts the body and parses the record; an unreadable success body is still a success', async () => {
    fetchMock.mockResolvedValueOnce(json(201, { data: wire }))
    const ch = await createNotifyChannel({ name: 'ops', url: 'https://h.test/a', tenantId: '' })
    expect(ch?.id).toBe('nc-1')
    const [, init] = fetchMock.mock.calls[0] ?? []
    expect(init?.method).toBe('POST')
    expect(JSON.parse(String(init?.body))).toEqual({ name: 'ops', url: 'https://h.test/a' })
    fetchMock.mockResolvedValueOnce(json(201, { data: {} }))
    // A success status is a success even when the body says nothing usable.
    expect(await createNotifyChannel({ name: 'ops', url: 'https://h.test/a', tenantId: '' })).toBeNull()
    fetchMock.mockResolvedValueOnce(new Response('not json', { status: 201 }))
    expect(await createNotifyChannel({ name: 'ops', url: 'https://h.test/a', tenantId: '' })).toBeNull()
  })

  it('maps error codes to messages that never contain the address', async () => {
    fetchMock.mockResolvedValueOnce(json(409, { error: { code: 'NOTIFY_CHANNEL_EXISTS', message: 'x' } }))
    await expect(createNotifyChannel({ name: 'o', url: 'https://h.test/tok', tenantId: '' })).rejects.toThrow(
      /already registered/,
    )
    fetchMock.mockResolvedValueOnce(json(500, {}))
    await expect(createNotifyChannel({ name: 'o', url: 'https://h.test/tok', tenantId: '' })).rejects.toThrow(
      'Create failed — 500',
    )
    fetchMock.mockResolvedValueOnce(json(404, { error: { code: 'TENANT_NOT_FOUND', message: 'Tenant not found' } }))
    await expect(createNotifyChannel({ name: 'o', url: 'https://h.test/tok', tenantId: 'x' })).rejects.toThrow(/Nothing was saved/)
    fetchMock.mockResolvedValueOnce(json(503, { error: { code: 'AUDIT_UNAVAILABLE', message: 'Audit trail unavailable; channel not created' } }))
    await expect(createNotifyChannel({ name: 'o', url: 'https://h.test/tok', tenantId: '' })).rejects.toThrow(/was not saved/)
    fetchMock.mockResolvedValueOnce(json(400, { error: { code: 'INVALID_NOTIFY_CHANNEL', message: 'invalid notify channel: url scheme must be https' } }))
    await expect(createNotifyChannel({ name: 'o', url: 'http://h.test/tok', tenantId: '' })).rejects.toThrow('url scheme must be https')
  })

  it('removes by encoded id and surfaces a failure', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { data: { deleted: 'a/b' } }))
    await removeNotifyChannel('a/b')
    const [url, init] = fetchMock.mock.calls[0] ?? []
    expect(String(url)).toBe('/api/v1/automation/notify-channels/a%2Fb')
    expect(init?.method).toBe('DELETE')
    fetchMock.mockResolvedValueOnce(json(404, { error: { code: 'NOTIFY_CHANNEL_NOT_FOUND', message: 'Notify channel not found' } }))
    await expect(removeNotifyChannel('x')).rejects.toThrow(/may already have been removed/)
    fetchMock.mockResolvedValueOnce(json(503, { error: { code: 'SERVICE_UNAVAILABLE', message: 'x' } }))
    await expect(removeNotifyChannel('x')).rejects.toThrow(/was not removed/)
  })

  it('says the passkey step was not completed on the 401 apiFetch returns after a dismissed tap, for create only', async () => {
    fetchMock.mockResolvedValueOnce(json(401, {}))
    await expect(createNotifyChannel({ name: 'o', url: 'https://h.test/tok', tenantId: '' })).rejects.toThrow(
      'The passkey step was not completed. Nothing was saved.',
    )
    fetchMock.mockResolvedValueOnce(json(403, {}))
    await expect(createNotifyChannel({ name: 'o', url: 'https://h.test/tok', tenantId: '' })).rejects.toThrow(/passkey step/)
    fetchMock.mockResolvedValueOnce(json(401, {}))
    await expect(removeNotifyChannel('x')).rejects.toThrow('Remove failed — 401')
  })

  it('shows TENANT_REQUIRED from the server', async () => {
    fetchMock.mockResolvedValueOnce(json(400, { error: { code: 'TENANT_REQUIRED', message: 'tenant_id is required' } }))
    await expect(createNotifyChannel({ name: 'o', url: 'https://h.test/tok', tenantId: '' })).rejects.toThrow('tenant_id is required')
  })

  it('answers a network failure with one fixed sentence, not the browser text', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('NetworkError when attempting to fetch https://h.test/secret'))
    const err = await createNotifyChannel({ name: 'o', url: 'https://h.test/secret', tenantId: '' }).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(NotifyChannelError)
    expect((err as Error).message).toBe('The request could not be sent. Check the connection and try again.')
    fetchMock.mockRejectedValueOnce(new TypeError('boom'))
    await expect(removeNotifyChannel('x')).rejects.toThrow('The request could not be sent')
  })

  it('flags a 404 NOTIFY_CHANNEL_NOT_FOUND on remove as notFound', async () => {
    fetchMock.mockResolvedValueOnce(json(404, { error: { code: 'NOTIFY_CHANNEL_NOT_FOUND', message: 'm' } }))
    const err = (await removeNotifyChannel('x').catch((e: unknown) => e)) as NotifyChannelError
    expect(err.notFound).toBe(true)
  })
})
