// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * selectorNamesStewards reads a selector as the controller's selector grammar does
 * (features/controller/fleet/selector): an id: term or a bare steward ID names devices.
 *
 * countMatchedStewards reads the count of an inline command's targets from the total of
 * one steward-list page of one steward.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { countMatchedStewards, selectorNamesStewards } from './runTenant.ts'

describe('selectorNamesStewards', () => {
  it.each([
    ['id:a', true],
    ['tag:prod id:a,b', true],
    ['steward-0a1b2c', true],
    ['steward-1700000000-0a1b', true],
    ['os:linux steward-ab12', true],
    ['msp-a/client-1/id:a', true],
    ['tag:prod', false],
    ['all', false],
    ['web-01', false],
    ['steward-xyz', false],
    ['steward-ab-cd-ef', false],
    ['name:"box id:a"', false],
    ['dna.id:a', false],
  ])('%s → %s', (selector, named) => {
    expect(selectorNamesStewards(selector)).toBe(named)
  })
})

describe('countMatchedStewards', () => {
  const fetchMock = vi.fn<typeof fetch>()

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    fetchMock.mockReset()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

  it('reads the total of one page of one steward, with the selector as q', async () => {
    fetchMock.mockResolvedValueOnce(
      json(200, { data: { stewards: [{ id: 's-1', tenant_id: 'root' }], total: 250, limit: 1, offset: 0 } }),
    )
    await expect(countMatchedStewards('tag:prod os:linux')).resolves.toBe(250)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const url = new URL(String(fetchMock.mock.calls[0]![0]), 'http://x')
    expect(url.pathname).toBe('/api/v1/stewards')
    expect(url.searchParams.get('limit')).toBe('1')
    expect(url.searchParams.get('q')).toBe('tag:prod os:linux')
    expect(url.searchParams.has('offset')).toBe(false)
  })

  it("a refused steward listing (403) is 'refused'", async () => {
    fetchMock.mockResolvedValueOnce(json(403, { error: 'forbidden' }))
    await expect(countMatchedStewards('tag:prod')).resolves.toBe('refused')
  })

  it('a failed read throws with its status', async () => {
    fetchMock.mockResolvedValueOnce(json(500, { error: 'boom' }))
    await expect(countMatchedStewards('tag:prod')).rejects.toThrow('Fleet query failed — 500')
  })

  it('an answer with no total throws', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { data: { stewards: [] } }))
    await expect(countMatchedStewards('tag:prod')).rejects.toThrow('unexpected response shape')
  })
})
