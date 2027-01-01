// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen } from '@testing-library/react'
import StewardsUndecidedNotice from './StewardsUndecidedNotice.tsx'
import { apiFetch } from '../api/client.ts'

const fetchMock = vi.fn<typeof fetch>()

async function answer(header: string | null, method = 'GET') {
  fetchMock.mockResolvedValueOnce(
    new Response('{}', { status: 200, headers: header === null ? {} : { 'X-Stewards-Undecided': header } }),
  )
  await act(async () => {
    await apiFetch('/api/v1/stewards?os=linux', { method })
  })
}

function report(count: number, ids: string[]): string {
  return JSON.stringify({ count, reason: 'dna_unreadable', steward_ids: ids })
}

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  vi.unstubAllGlobals()
})

describe('StewardsUndecidedNotice', () => {
  it('names the stewards in a status region and keeps it over answers without the header', async () => {
    render(<StewardsUndecidedNotice />)
    expect(screen.queryByTestId('undecided-notice')).toBeNull()
    await answer(report(2, ['a', 'b']))
    await answer(null)
    expect(screen.getByRole('status')).toHaveTextContent(
      '2 stewards were left out because their stored DNA cannot be read: a, b',
    )
  })

  it('names the stewards whose tags cannot be read, next to those without DNA', async () => {
    render(<StewardsUndecidedNotice />)
    const tags = JSON.stringify({ count: 1, reason: 'tags_unreadable', steward_ids: ['c'] })
    const send = async (headers: Record<string, string>, method = 'GET') => {
      fetchMock.mockResolvedValueOnce(new Response('{}', { status: 200, headers }))
      await act(async () => {
        await apiFetch('/api/v1/fleet', { method })
      })
    }
    await send({ 'X-Stewards-Undecided-Tags': tags })
    expect(screen.getByRole('status')).toHaveTextContent('1 steward was left out because its tags cannot be read: c')
    fireEvent.click(screen.getByTestId('undecided-dismiss-btn'))
    await send({ 'X-Stewards-Undecided': report(1, ['a']), 'X-Stewards-Undecided-Tags': tags })
    expect(screen.getByRole('status')).toHaveTextContent(
      '1 steward was left out because its stored DNA cannot be read: a',
    )
    expect(screen.getByRole('status')).not.toHaveTextContent('tags cannot be read')
    fireEvent.click(screen.getByTestId('undecided-dismiss-btn'))
    await send({ 'X-Stewards-Undecided': report(1, ['a']), 'X-Stewards-Undecided-Tags': tags })
    await send({ 'X-Stewards-Undecided': report(1, ['a']) })
    expect(screen.queryByRole('status')).toBeNull()
    await send({ 'X-Stewards-Undecided': report(1, ['a']), 'X-Stewards-Undecided-Tags': tags }, 'POST')
    expect(screen.getByRole('status')).toHaveTextContent(
      '1 steward was left out because its stored DNA cannot be read: a. 1 steward was left out because its tags cannot be read: c',
    )
  })

  it('shows a few IDs and counts the rest', async () => {
    render(<StewardsUndecidedNotice />)
    await answer(report(60, ['a', 'b', 'c', 'd', 'e', 'f', 'g']))
    expect(screen.getByRole('status')).toHaveTextContent('a, b, c, d, e and 55 more')
  })

  it('stays dismissed for the same stewards and returns for others', async () => {
    render(<StewardsUndecidedNotice />)
    await answer(report(1, ['a']))
    expect(screen.getByRole('status')).toHaveTextContent('1 steward was left out because its stored DNA')
    fireEvent.click(screen.getByTestId('undecided-dismiss-btn'))
    await answer(report(1, ['a']))
    expect(screen.queryByTestId('undecided-notice')).toBeNull()
    await answer(report(1, ['b']))
    expect(screen.getByRole('status')).toHaveTextContent('b')
  })

  it('keeps the shown report when a dismissed one arrives again', async () => {
    render(<StewardsUndecidedNotice />)
    await answer(report(1, ['a']))
    fireEvent.click(screen.getByTestId('undecided-dismiss-btn'))
    await answer(report(1, ['b']))
    await answer(report(1, ['a']))
    expect(screen.getByRole('status')).toHaveTextContent('cannot be read: b')
  })

  it('does not show again any of the reports that were dismissed', async () => {
    render(<StewardsUndecidedNotice />)
    for (const id of ['a', 'b']) {
      await answer(report(1, [id]))
      fireEvent.click(screen.getByTestId('undecided-dismiss-btn'))
    }
    await answer(report(1, ['a']))
    expect(screen.queryByTestId('undecided-notice')).toBeNull()
  })

  it('shows the report of an action again after the same one was dismissed', async () => {
    render(<StewardsUndecidedNotice />)
    await answer(report(1, ['a']))
    for (let i = 0; i < 2; i++) {
      fireEvent.click(screen.getByTestId('undecided-dismiss-btn'))
      await answer(report(1, ['a']))
      expect(screen.queryByTestId('undecided-notice')).toBeNull()
      await answer(report(1, ['a']), 'POST')
      expect(screen.getByRole('status')).toHaveTextContent('cannot be read: a')
    }
  })

  it('keeps the report of an action over that of a later read, until it is dismissed', async () => {
    render(<StewardsUndecidedNotice />)
    await answer(report(1, ['a']), 'POST')
    await answer(report(1, ['b']))
    expect(screen.getByRole('status')).toHaveTextContent('cannot be read: a')
    await answer(report(1, ['c']), 'POST')
    expect(screen.getByRole('status')).toHaveTextContent('cannot be read: c')
    fireEvent.click(screen.getByTestId('undecided-dismiss-btn'))
    await answer(report(1, ['b']))
    expect(screen.getByRole('status')).toHaveTextContent('cannot be read: b')
  })

  it.each([
    'not json',
    'null',
    '[]',
    '{"count":1,"reason":"other","steward_ids":["a"]}',
    '{"count":"1","reason":"dna_unreadable","steward_ids":["a"]}',
    '{"count":1,"reason":"dna_unreadable","steward_ids":"a"}',
  ])('shows nothing for the header %s', async (header) => {
    render(<StewardsUndecidedNotice />)
    await answer(header)
    expect(screen.queryByTestId('undecided-notice')).toBeNull()
  })

  it('renders an ID as text', async () => {
    render(<StewardsUndecidedNotice />)
    await answer(report(1, ['<img src=x>']))
    expect(screen.getByRole('status')).toHaveTextContent('<img src=x>')
    expect(document.querySelector('img')).toBeNull()
  })
})
